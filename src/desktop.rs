//! Windows 单文件 EXE 的原生双栏 GUI（不依赖任何浏览器 / Web 服务）。
//!
//! 特点：
//! - Win32 原生控件（SysListView32 虚拟列表），全量结果驻留内存、按需取单元格文本，
//!   不设返回上限、不抽样、不提前终止，保证显示/复制/导出的数据完整、真实、一致。
//! - 查询在后台线程执行，通过 mpsc 事件 + WM_TIMER 非阻塞喂给 GUI 线程；
//!   消息循环不做阻塞等待，窗口始终可操作、可随时停止。
//! - 两栏完全独立，均从同一份总 LOG 第一行完整扫描。

#![cfg(windows)]
#![allow(clippy::upper_case_acronyms)]

use std::ffi::{c_int, c_void, OsStr};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;
use memchr::memmem::{Finder, FinderBuilder};
use regex::Regex;

use crate::parse::{extract_level, extract_time_smart, parse_time_bound, Level};

const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_COMMAND: u32 = 0x0111;
const WM_NOTIFY: u32 = 0x004E;
const WM_TIMER: u32 = 0x0113;
const WM_PAINT: u32 = 0x000F;
const WM_SETFONT: u32 = 0x0030;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_DROPFILES: u32 = 0x0233;
const WM_ERASEBKGND: u32 = 0x0014;

const LVN_FIRST: i32 = -100;
const LVN_GETDISPINFOW: u32 = (LVN_FIRST - 77) as u32;
const LVN_GETDISPINFOA: u32 = (LVN_FIRST - 50) as u32;
const LVN_ITEMCHANGED: u32 = (LVN_FIRST - 1) as u32;
const NM_CLICK: u32 = 0xFFFF_FFFE;

const LVM_FIRST: u32 = 0x1000;
const LVM_SETITEMCOUNT: u32 = LVM_FIRST + 47;
const LVM_INSERTCOLUMNW: u32 = LVM_FIRST + 97;
const LVM_SETCOLUMNWIDTH: u32 = LVM_FIRST + 30;
const LVM_GETNEXTITEM: u32 = LVM_FIRST + 12;
const LVM_SETEXTENDEDLISTVIEWSTYLE: u32 = LVM_FIRST + 54;
const LVM_GETHEADER: u32 = LVM_FIRST + 31;
const CB_SETITEMHEIGHT: u32 = 0x0153;

const LVNI_SELECTED: isize = 2;
const LVIF_TEXT: u32 = 0x0001;
const LVCF_WIDTH: u32 = 0x0002;
const LVCF_TEXT: u32 = 0x0004;
const LVCF_SUBITEM: u32 = 0x0008;
const LVS_REPORT: u32 = 0x0001;
const LVS_SINGLESEL: u32 = 0x0004;
const LVS_SHOWSELALWAYS: u32 = 0x0008;
const LVS_OWNERDATA: u32 = 0x1000;
const LVS_NOSORTHEADER: u32 = 0x8000;
const LVS_EX_FULLROWSELECT: isize = 0x0000_0020;
const LVS_EX_GRIDLINES: isize = 0x0000_0001;
const LVS_EX_DOUBLEBUFFER: isize = 0x0001_0000;

const CB_ADDSTRING: u32 = 0x0143;
const CB_SETCURSEL: u32 = 0x014E;
const CB_GETCURSEL: u32 = 0x0147;
const CBS_DROPDOWNLIST: u32 = 0x0003;

const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const WS_CLIPSIBLINGS: u32 = 0x0400_0000;
const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_BORDER: u32 = 0x0080_0000;
const WS_TABSTOP: u32 = 0x0001_0000;
const WS_HSCROLL: u32 = 0x0010_0000;
const WS_VSCROLL: u32 = 0x0020_0000;
const WS_EX_ACCEPTFILES: u32 = 0x0000_0010;
const WS_EX_CLIENTEDGE: u32 = 0x0000_0200;
const BS_AUTOCHECKBOX: u32 = 0x0000_0003;
const BS_PUSHBUTTON: u32 = 0x0000_0000;
const ES_AUTOHSCROLL: u32 = 0x0000_0080;
const ES_MULTILINE: u32 = 0x0000_0004;
const ES_AUTOVSCROLL: u32 = 0x0000_0040;
const ES_READONLY: u32 = 0x0000_0800;
const EM_GETSEL: u32 = 0x00B0;
const WM_GETTEXT: u32 = 0x000D;
const WM_GETTEXTLENGTH: u32 = 0x000E;
const SS_LEFT: u32 = 0x0000_0000;
const SS_CENTERIMAGE: u32 = 0x0000_0200;
const CW_USEDEFAULT: c_int = i32::MIN;
const SW_SHOWNORMAL: c_int = 1;
const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const COLOR_WINDOW: c_int = 5;
const DEFAULT_GUI_FONT: c_int = 17;
const DEFAULT_CHARSET: u32 = 1;
const OUT_TT_PRECIS: u32 = 4;
const CLIP_DEFAULT_PRECIS: u32 = 0;
const CLEARTYPE_QUALITY: u32 = 5;
const DEFAULT_PITCH: u32 = 0;
const FF_SWISS: u32 = 0x20;
const IDC_ARROW: *const u16 = 32512usize as *const u16;
const GWLP_USERDATA: c_int = -21;
const GWLP_WNDPROC: c_int = -4;
const VK_RETURN: usize = 0x0D;
const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
const OFN_EXPLORER: u32 = 0x0008_0000;
const MB_OK: u32 = 0;
const MB_ICONERROR: u32 = 0x0000_0010;
const CF_UNICODETEXT: u32 = 13;
const GMEM_MOVEABLE: u32 = 0x0002;
const TIMER_EVENTS: usize = 1;

// 顶部控件 ID
const ID_FILE_EDIT: c_int = 501;
const ID_BROWSE: c_int = 502;
const ID_RELOAD: c_int = 503;
const ID_FILE_INFO: c_int = 504;
const ID_GLOBAL_STATUS: c_int = 505;

// 每栏控件本地 ID，全局 ID = pane * 100 + local
const L_KW: c_int = 1;
const L_MODE: c_int = 2;
const L_LV0: c_int = 3;
const L_SINCE: c_int = 8;
const L_UNTIL: c_int = 9;
const L_REGEX: c_int = 10;
const L_EXCLUDE: c_int = 11;
const L_CI: c_int = 12;
const L_UTC: c_int = 13;
const L_UNTIME: c_int = 14;
const L_RUN: c_int = 15;
const L_STOP: c_int = 16;
const L_CLEAR: c_int = 17;
const L_COPYSEL: c_int = 18;
const L_COPYALL: c_int = 19;
const L_EXPTXT: c_int = 20;
const L_EXPCSV: c_int = 21;
const L_LIST: c_int = 22;
const L_STATUS: c_int = 23;
const L_TITLE: c_int = 24;
const L_LABELS: [c_int; 8] = [25, 26, 27, 28, 29, 30, 31, 32];
const L_HINT: c_int = 33;
const L_DETAIL: c_int = 34;
const L_COPYSEL_TEXT: c_int = 35;
const L_DETAIL_HINT: c_int = 36;

fn cid(pane: usize, local: c_int) -> c_int {
    (pane as c_int) * 100 + local
}
fn pane_from_cid(id: c_int) -> Option<(usize, c_int)> {
    if (1..100).contains(&id) {
        Some((0, id))
    } else if (100..200).contains(&id) {
        Some((1, id - 100))
    } else {
        None
    }
}

type HWND = *mut c_void;
type HINSTANCE = *mut c_void;
type HGDIOBJ = *mut c_void;
type HMENU = *mut c_void;
type HDROP = *mut c_void;
type HBRUSH = *mut c_void;
type HGLOBAL = *mut c_void;
type WNDPROC = unsafe extern "system" fn(HWND, u32, usize, isize) -> isize;

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    wnd_proc: WNDPROC,
    cls_extra: c_int,
    win_extra: c_int,
    h_instance: HINSTANCE,
    h_icon: *mut c_void,
    h_cursor: *mut c_void,
    h_brush: HBRUSH,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: *mut c_void,
}

#[repr(C)]
struct Msg {
    hwnd: HWND,
    message: u32,
    w_param: usize,
    l_param: isize,
    time: u32,
    pt_x: i32,
    pt_y: i32,
}

#[repr(C)]
struct PaintStruct {
    hdc: *mut c_void,
    f_erase: c_int,
    rc_left: i32,
    rc_top: i32,
    rc_right: i32,
    rc_bottom: i32,
    rc_restore_left: i32,
    rc_restore_top: i32,
    rc_restore_right: i32,
    rc_restore_bottom: i32,
    f_inc_update: c_int,
}

#[repr(C)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct NmHdr {
    hwnd_from: HWND,
    id_from: usize,
    code: u32,
}

#[repr(C)]
struct LvItemW {
    mask: u32,
    i_item: i32,
    i_sub_item: i32,
    state: u32,
    state_mask: u32,
    psz_text: *mut u16,
    cch_text_max: i32,
    i_image: i32,
    l_param: isize,
    i_indent: i32,
    i_group_id: i32,
    c_columns: u32,
    pu_columns: *mut u32,
    pi_col_fmt: *mut i32,
    i_group: i32,
}

#[repr(C)]
struct NmLvDispInfoW {
    hdr: NmHdr,
    item: LvItemW,
}

#[repr(C)]
struct LvColumnW {
    mask: u32,
    fmt: i32,
    cx: i32,
    psz_text: *mut u16,
    cch_text_max: i32,
    i_sub_item: i32,
    i_image: i32,
    i_order: i32,
    cx_min: i32,
    cx_max: i32,
}

#[repr(C)]
struct OpenFileNameW {
    struct_size: u32,
    hwnd_owner: HWND,
    h_instance: HINSTANCE,
    lpstr_filter: *const u16,
    lpstr_custom_filter: *mut u16,
    n_max_cust_filter: u32,
    n_filter_index: u32,
    lpstr_file: *mut u16,
    n_max_file: u32,
    lpstr_file_title: *mut u16,
    n_max_file_title: u32,
    lpstr_initial_dir: *const u16,
    lpstr_title: *const u16,
    flags: u32,
    n_file_offset: u16,
    n_file_extension: u16,
    lpstr_def_ext: *const u16,
    l_cust_data: isize,
    lpfn_hook: *mut c_void,
    lp_template_name: *const u16,
    pv_reserved: *mut c_void,
    dw_reserved: u32,
    flags_ex: u32,
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: c_int,
        y: c_int,
        w: c_int,
        h: c_int,
        hwnd_parent: HWND,
        h_menu: HMENU,
        h_instance: HINSTANCE,
        lp_param: *mut c_void,
    ) -> HWND;
    fn ShowWindow(hwnd: HWND, n_cmd_show: c_int) -> c_int;
    fn UpdateWindow(hwnd: HWND) -> c_int;
    fn GetMessageW(lp_msg: *mut Msg, hwnd: HWND, min: u32, max: u32) -> c_int;
    fn TranslateMessage(lp_msg: *const Msg) -> c_int;
    fn DispatchMessageW(lp_msg: *const Msg) -> isize;
    fn DefWindowProcW(hwnd: HWND, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn PostQuitMessage(exit_code: c_int);
    fn SendMessageW(hwnd: HWND, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn SendDlgItemMessageW(
        hwnd: HWND,
        id: c_int,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize;
    fn GetDlgItem(hwnd: HWND, id: c_int) -> HWND;
    fn GetParent(hwnd: HWND) -> HWND;
    fn CallWindowProcW(
        lp_prev_wnd_proc: WNDPROC,
        hwnd: HWND,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize;
    fn GetDlgItemTextW(hwnd: HWND, id: c_int, buf: *mut u16, max: c_int) -> c_int;
    fn SetDlgItemTextW(hwnd: HWND, id: c_int, text: *const u16) -> c_int;
    fn IsDlgButtonChecked(hwnd: HWND, id: c_int) -> u32;
    fn GetClientRect(hwnd: HWND, rect: *mut Rect) -> c_int;
    fn MoveWindow(hwnd: HWND, x: c_int, y: c_int, w: c_int, h: c_int, repaint: c_int) -> c_int;
    fn InvalidateRect(hwnd: HWND, rect: *const Rect, erase: c_int) -> c_int;
    fn BeginPaint(hwnd: HWND, ps: *mut PaintStruct) -> *mut c_void;
    fn EndPaint(hwnd: HWND, ps: *const PaintStruct) -> c_int;
    fn SetWindowLongPtrW(hwnd: HWND, index: c_int, value: isize) -> isize;
    fn GetWindowLongPtrW(hwnd: HWND, index: c_int) -> isize;
    fn SetCapture(hwnd: HWND) -> HWND;
    fn ReleaseCapture() -> c_int;
    fn GetStockObject(index: c_int) -> HGDIOBJ;
    fn CreateFontW(
        n_height: c_int,
        n_width: c_int,
        n_escapement: c_int,
        n_orientation: c_int,
        fn_weight: c_int,
        b_italic: u32,
        b_underline: u32,
        b_strike_out: u32,
        fdw_char_set: u32,
        fdw_out_precision: u32,
        fdw_clip_precision: u32,
        fdw_quality: u32,
        fdw_pitch_and_family: u32,
        lpsz_face: *const u16,
    ) -> HGDIOBJ;
    fn SetProcessDPIAware() -> c_int;
    fn LoadCursorW(h_instance: HINSTANCE, lp_cursor_name: *const u16) -> *mut c_void;
    fn SetTimer(hwnd: HWND, id: usize, elapse: u32, proc: *mut c_void) -> usize;
    fn MessageBoxW(hwnd: HWND, text: *const u16, caption: *const u16, u_type: u32) -> c_int;
    fn OpenClipboard(hwnd: HWND) -> c_int;
    fn CloseClipboard() -> c_int;
    fn EmptyClipboard() -> c_int;
    fn SetClipboardData(format: u32, h_mem: HGLOBAL) -> HGLOBAL;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn GetModuleHandleW(lp_module_name: *const u16) -> HINSTANCE;
    fn GlobalAlloc(flags: u32, bytes: usize) -> HGLOBAL;
    fn GlobalLock(h_mem: HGLOBAL) -> *mut c_void;
    fn GlobalUnlock(h_mem: HGLOBAL) -> c_int;
    fn GlobalFree(h_mem: HGLOBAL) -> HGLOBAL;
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateSolidBrush(color: u32) -> HBRUSH;
    fn DeleteObject(obj: HGDIOBJ) -> c_int;
    fn FillRect(hdc: *mut c_void, rect: *const Rect, brush: HBRUSH) -> c_int;
}

#[link(name = "comdlg32")]
extern "system" {
    fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> c_int;
    fn GetSaveFileNameW(lpofn: *mut OpenFileNameW) -> c_int;
}

#[link(name = "shell32")]
extern "system" {
    fn DragAcceptFiles(hwnd: HWND, accept: c_int);
    fn DragQueryFileW(h_drop: HDROP, file: u32, buf: *mut u16, cch: u32) -> u32;
    fn DragFinish(h_drop: HDROP);
}

#[repr(C)]
struct ProcessMemoryCounters {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
}

#[link(name = "psapi")]
extern "system" {
    fn GetProcessMemoryInfo(
        process: *mut c_void,
        counters: *mut ProcessMemoryCounters,
        cb: u32,
    ) -> c_int;
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn from_wide(words: &[u16]) -> String {
    let end = words.iter().position(|&c| c == 0).unwrap_or(words.len());
    String::from_utf16_lossy(&words[..end])
}

fn dlg_text(hwnd: HWND, id: c_int) -> String {
    let mut buf = vec![0u16; 4096];
    let n = unsafe { GetDlgItemTextW(hwnd, id, buf.as_mut_ptr(), buf.len() as c_int) };
    from_wide(&buf[..n as usize])
}

fn set_dlg_text(hwnd: HWND, id: c_int, s: &str) {
    let w = wide(s);
    unsafe { SetDlgItemTextW(hwnd, id, w.as_ptr()) };
}

fn checked(hwnd: HWND, id: c_int) -> bool {
    unsafe { IsDlgButtonChecked(hwnd, id) != 0 }
}

unsafe fn message_box(hwnd: HWND, text: &str, icon: u32) {
    let t = wide(text);
    let c = wide("logwash");
    MessageBoxW(hwnd, t.as_ptr(), c.as_ptr(), MB_OK | icon);
}

unsafe fn make_control(
    parent: HWND,
    class: &str,
    text: &str,
    id: c_int,
    style: u32,
    ex_style: u32,
    font: HGDIOBJ,
) -> HWND {
    let cls = wide(class);
    let title = wide(text);
    let h = CreateWindowExW(
        ex_style,
        cls.as_ptr(),
        title.as_ptr(),
        WS_CHILD | WS_VISIBLE | style,
        0,
        0,
        10,
        10,
        parent,
        id as HMENU,
        null_mut(),
        null_mut(),
    );
    if !h.is_null() {
        SendMessageW(h, WM_SETFONT, font as usize, 1);
    }
    h
}

unsafe fn set_clipboard(text: &str) -> bool {
    let w = wide(text);
    let bytes = w.len() * 2;
    if OpenClipboard(null_mut()) == 0 {
        return false;
    }
    EmptyClipboard();
    let h = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if h.is_null() {
        CloseClipboard();
        return false;
    }
    let ptr = GlobalLock(h) as *mut u16;
    if ptr.is_null() {
        GlobalFree(h);
        CloseClipboard();
        return false;
    }
    std::ptr::copy_nonoverlapping(w.as_ptr(), ptr, w.len());
    GlobalUnlock(h);
    let ok = !SetClipboardData(CF_UNICODETEXT, h).is_null();
    if !ok {
        GlobalFree(h);
    }
    CloseClipboard();
    ok
}

unsafe fn browse_file(hwnd: HWND, save: bool, title: &str, filter: &str, default: &str) -> Option<String> {
    let mut file = vec![0u16; 2048];
    for (i, ch) in default.encode_utf16().enumerate() {
        if i + 1 >= file.len() { break; }
        file[i] = ch;
    }
    let f = wide(filter);
    let t = wide(title);
    let mut ofn = OpenFileNameW {
        struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
        hwnd_owner: hwnd,
        h_instance: GetModuleHandleW(null()),
        lpstr_filter: f.as_ptr(),
        lpstr_custom_filter: null_mut(),
        n_max_cust_filter: 0,
        n_filter_index: 1,
        lpstr_file: file.as_mut_ptr(),
        n_max_file: file.len() as u32,
        lpstr_file_title: null_mut(),
        n_max_file_title: 0,
        lpstr_initial_dir: null(),
        lpstr_title: t.as_ptr(),
        flags: if save { OFN_OVERWRITEPROMPT } else { OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST } | OFN_EXPLORER,
        n_file_offset: 0,
        n_file_extension: 0,
        lpstr_def_ext: null(),
        l_cust_data: 0,
        lpfn_hook: null_mut(),
        lp_template_name: null(),
        pv_reserved: null_mut(),
        dw_reserved: 0,
        flags_ex: 0,
    };
    let ok = if save { GetSaveFileNameW(&mut ofn) } else { GetOpenFileNameW(&mut ofn) };
    if ok != 0 { Some(from_wide(&file)) } else { None }
}

// ---------------------------------------------------------------------------
// 查询条件与后台扫描（全表、无上限、原样保留）
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct QueryConditions {
    pub keywords: Vec<String>,
    pub keyword_mode_all: bool,
    pub levels: Vec<Level>,
    pub since: String,
    pub until: String,
    pub regex: String,
    pub exclude: String,
    pub case_insensitive: bool,
    pub utc: bool,
    pub keep_untimestamped: bool,
}

struct CompiledKeyword {
    finder: Finder<'static>,
    lower_needed: bool,
}

impl CompiledKeyword {
    fn compile(raw: &str, ci: bool) -> Self {
        let needle = if ci { raw.as_bytes().to_ascii_lowercase() } else { raw.as_bytes().to_vec() };
        Self {
            finder: FinderBuilder::new().build_forward_owned(needle),
            lower_needed: ci,
        }
    }
    fn found(&self, bytes: &[u8], lower: &[u8]) -> bool {
        let haystack = if self.lower_needed { lower } else { bytes };
        self.finder.find(haystack).is_some()
    }
}

struct CompiledConditions {
    keywords: Vec<CompiledKeyword>,
    keyword_mode_all: bool,
    levels: Vec<Level>,
    include_re: Option<Regex>,
    exclude_re: Option<Regex>,
    since: Option<i64>,
    until: Option<i64>,
    utc: bool,
    keep_untimestamped: bool,
    lower_needed: bool,
    needs_level: bool,
    time_active: bool,
}

impl CompiledConditions {
    fn compile(c: &QueryConditions) -> anyhow::Result<Self> {
        let keywords: Vec<String> = c
            .keywords
            .iter()
            .flat_map(|s| s.split([',', '，', ' ', '\t']))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let lower_needed = c.case_insensitive && !keywords.is_empty();
        let compiled_kw = keywords.iter().map(|k| CompiledKeyword::compile(k, c.case_insensitive)).collect();
        let compile_re = |raw: &str, label: &str| -> anyhow::Result<Option<Regex>> {
            let t = raw.trim();
            if t.is_empty() { return Ok(None); }
            let pat = if c.case_insensitive { format!("(?i){t}") } else { t.to_string() };
            Regex::new(&pat).map(Some).map_err(|e| anyhow::anyhow!("{label}正则无效：{e}"))
        };
        let include_re = compile_re(&c.regex, "包含")?;
        let exclude_re = compile_re(&c.exclude, "排除")?;
        let parse_bound = |raw: &str| -> anyhow::Result<Option<i64>> {
            if raw.trim().is_empty() { Ok(None) } else { parse_time_bound(raw.trim(), c.utc, None).map(Some) }
        };
        let since = parse_bound(&c.since)?;
        let until = parse_bound(&c.until)?;
        if let (Some(s), Some(u)) = (since, until) {
            if s > u { anyhow::bail!("起始时间不能晚于结束时间"); }
        }
        Ok(Self {
            keywords: compiled_kw,
            keyword_mode_all: c.keyword_mode_all,
            levels: c.levels.clone(),
            include_re,
            exclude_re,
            since,
            until,
            utc: c.utc,
            keep_untimestamped: c.keep_untimestamped,
            lower_needed,
            needs_level: !c.levels.is_empty(),
            time_active: since.is_some() || until.is_some(),
        })
    }

    /// 命中返回 (级别, 时间显示文本)；未命中返回 None。
    fn matches(&self, text: &str, lower: &[u8]) -> Option<(Option<Level>, String)> {
        let bytes = text.as_bytes();
        if let Some(re) = &self.exclude_re {
            if re.is_match(text) { return None; }
        }
        if !self.keywords.is_empty() {
            let hit = if self.keyword_mode_all {
                self.keywords.iter().all(|k| k.found(bytes, lower))
            } else {
                self.keywords.iter().any(|k| k.found(bytes, lower))
            };
            if !hit { return None; }
        }
        if let Some(re) = &self.include_re {
            if !re.is_match(text) { return None; }
        }
        let level = if self.needs_level { extract_level(text) } else { None };
        if !self.levels.is_empty() && !level.is_some_and(|l| self.levels.contains(&l)) {
            return None;
        }
        // 智能提取一次，同时用于时间过滤与显示，确保两者完全一致
        let time = extract_time_smart(text, self.utc);
        if self.time_active {
            let ok = match time.as_ref().map(|t| t.ms) {
                Some(ms) => self.since.is_none_or(|s| ms >= s) && self.until.is_none_or(|u| ms <= u),
                None => self.keep_untimestamped,
            };
            if !ok { return None; }
        }
        let display = time.map(|t| t.display).unwrap_or_else(|| "—".to_string());
        Some((level, display))
    }
}

#[derive(Clone)]
struct Row {
    line: u64,
    level: Option<Level>,
    time: String,
    text: String,
}

enum GuiEvent {
    StoreReady { pane: usize, query_id: u64, path: PathBuf },
    Rows { pane: usize, query_id: u64, offsets: Vec<u64> },
    Progress { pane: usize, query_id: u64, scanned: u64, matched: u64 },
    Done { pane: usize, query_id: u64, scanned: u64, matched: u64, overlong: u64, cancelled: bool, elapsed_ms: u64 },
    Error { pane: usize, query_id: u64, message: String },
    FileInfo { name: String, size: u64, lines: u64, ready: bool },
    Clipboard { text: String, message: String },
}

const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
/// 剪贴板物理承载上限，超出时引导使用流式文件导出（不限制结果集本身）
const MAX_CLIPBOARD_BYTES: usize = 64 * 1024 * 1024;
const ROW_HEADER_LEN: u64 = 17;

fn strip_eol(buf: &[u8]) -> &[u8] {
    let mut end = buf.len();
    if end > 0 && buf[end - 1] == b'\n' { end -= 1; }
    if end > 0 && buf[end - 1] == b'\r' { end -= 1; }
    &buf[..end]
}

fn decode_line(bytes: &[u8]) -> String {
    crate::parse::decode_log_bytes(bytes)
}

fn level_code(level: Option<Level>) -> u8 {
    match level {
        None => 0,
        Some(Level::Trace) => 1,
        Some(Level::Debug) => 2,
        Some(Level::Info) => 3,
        Some(Level::Warn) => 4,
        Some(Level::Error) => 5,
    }
}

fn code_level(code: u8) -> Option<Level> {
    match code {
        1 => Some(Level::Trace),
        2 => Some(Level::Debug),
        3 => Some(Level::Info),
        4 => Some(Level::Warn),
        5 => Some(Level::Error),
        _ => None,
    }
}

/// 紧凑二进制行格式：line(u64) + level(u8) + time_len(u32) + text_len(u32) + time + text
fn write_row(w: &mut impl Write, row: &Row) -> std::io::Result<()> {
    let time = row.time.as_bytes();
    let text = row.text.as_bytes();
    w.write_all(&row.line.to_le_bytes())?;
    w.write_all(&[level_code(row.level)])?;
    w.write_all(&(time.len() as u32).to_le_bytes())?;
    w.write_all(&(text.len() as u32).to_le_bytes())?;
    w.write_all(time)?;
    w.write_all(text)
}

fn read_row(file: &mut File, offset: u64) -> std::io::Result<Row> {
    file.seek(SeekFrom::Start(offset))?;
    let mut head = [0u8; ROW_HEADER_LEN as usize];
    file.read_exact(&mut head)?;
    let line = u64::from_le_bytes(head[0..8].try_into().unwrap());
    let level = code_level(head[8]);
    let tlen = u32::from_le_bytes(head[9..13].try_into().unwrap()) as usize;
    let xlen = u32::from_le_bytes(head[13..17].try_into().unwrap()) as usize;
    if tlen + xlen > MAX_LINE_BYTES * 2 + 64 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "结果缓存行长度异常"));
    }
    let mut payload = vec![0u8; tlen + xlen];
    file.read_exact(&mut payload)?;
    Ok(Row {
        line,
        level,
        time: String::from_utf8_lossy(&payload[..tlen]).into_owned(),
        text: String::from_utf8_lossy(&payload[tlen..]).into_owned(),
    })
}

fn read_next_row(reader: &mut impl Read) -> std::io::Result<Option<Row>> {
    let mut head = [0u8; ROW_HEADER_LEN as usize];
    match reader.read(&mut head)? {
        0 => return Ok(None),
        n if n == head.len() => {}
        _ => return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "结果缓存损坏")),
    }
    let line = u64::from_le_bytes(head[0..8].try_into().unwrap());
    let level = code_level(head[8]);
    let tlen = u32::from_le_bytes(head[9..13].try_into().unwrap()) as usize;
    let xlen = u32::from_le_bytes(head[13..17].try_into().unwrap()) as usize;
    if tlen + xlen > MAX_LINE_BYTES * 2 + 64 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "结果缓存行长度异常"));
    }
    let mut payload = vec![0u8; tlen + xlen];
    reader.read_exact(&mut payload)?;
    Ok(Some(Row {
        line,
        level,
        time: String::from_utf8_lossy(&payload[..tlen]).into_owned(),
        text: String::from_utf8_lossy(&payload[tlen..]).into_owned(),
    }))
}

fn spawn_query(
    pane: usize,
    query_id: u64,
    input: PathBuf,
    cond: QueryConditions,
    cancel: Arc<AtomicBool>,
    tx: SyncSender<GuiEvent>,
) {
    thread::spawn(move || {
        let started = Instant::now();
        let compiled = match CompiledConditions::compile(&cond) {
            Ok(c) => c,
            Err(e) => {
                let _ = tx.send(GuiEvent::Error { pane, query_id, message: format!("{e:#}") });
                return;
            }
        };
        let file = match File::open(&input) {
            Ok(f) => f,
            Err(e) => {
                let _ = tx.send(GuiEvent::Error { pane, query_id, message: format!("打开文件失败：{e}") });
                return;
            }
        };
        // 结果流式写入临时文件，内存只保留 8 字节/行的偏移索引，不设人为结果上限
        let store_path = std::env::temp_dir().join(format!(
            "logwash-rows-{}-{}-{}.bin",
            std::process::id(),
            pane,
            query_id
        ));
        let mut store = match File::create(&store_path).map(|f| BufWriter::with_capacity(64 * 1024, f)) {
            Ok(w) => w,
            Err(e) => {
                let _ = tx.send(GuiEvent::Error { pane, query_id, message: format!("创建结果缓存失败：{e}") });
                return;
            }
        };
        if tx.send(GuiEvent::StoreReady { pane, query_id, path: store_path }).is_err() {
            return;
        }

        let mut reader = BufReader::with_capacity(256 * 1024, file);
        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        let mut offsets: Vec<u64> = Vec::with_capacity(256);
        let mut pos = 0u64;
        let mut line_no = 0u64;
        let mut matched = 0u64;
        let mut overlong = 0u64;
        let mut last_progress = Instant::now();

        let flush_batch = |store: &mut BufWriter<File>,
                           offsets: &mut Vec<u64>,
                           tx: &SyncSender<GuiEvent>|
         -> bool {
            if offsets.is_empty() { return true; }
            if let Err(e) = store.flush() {
                let _ = tx.send(GuiEvent::Error { pane, query_id, message: format!("写入结果缓存失败：{e}") });
                return false;
            }
            let batch = std::mem::take(offsets);
            tx.send(GuiEvent::Rows { pane, query_id, offsets: batch }).is_ok()
        };

        loop {
            if cancel.load(Ordering::Relaxed) { break; }
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let _ = tx.send(GuiEvent::Error {
                        pane, query_id,
                        message: format!("读取日志失败（已停止以避免遗漏）：{e}"),
                    });
                    return;
                }
            }
            line_no += 1;
            let content = strip_eol(&buf);
            if content.len() > MAX_LINE_BYTES {
                overlong += 1;
                continue;
            }
            let text = decode_line(content);
            let lower: Vec<u8> = if compiled.lower_needed {
                text.as_bytes().to_ascii_lowercase()
            } else {
                Vec::new()
            };
            if let Some((level, time)) = compiled.matches(text.as_str(), &lower) {
                matched += 1;
                let row = Row { line: line_no, level, time, text };
                offsets.push(pos);
                if let Err(e) = write_row(&mut store, &row) {
                    let _ = tx.send(GuiEvent::Error { pane, query_id, message: format!("写入结果缓存失败：{e}") });
                    return;
                }
                pos += ROW_HEADER_LEN + row.time.len() as u64 + row.text.len() as u64;
                if offsets.len() >= 256 && !flush_batch(&mut store, &mut offsets, &tx) {
                    return;
                }
            }
            if last_progress.elapsed().as_millis() >= 80 {
                let _ = tx.send(GuiEvent::Progress { pane, query_id, scanned: line_no, matched });
                last_progress = Instant::now();
            }
        }
        if !flush_batch(&mut store, &mut offsets, &tx) {
            return;
        }
        let _ = tx.send(GuiEvent::Done {
            pane,
            query_id,
            scanned: line_no,
            matched,
            overlong,
            cancelled: cancel.load(Ordering::Relaxed),
            elapsed_ms: (started.elapsed().as_secs_f64() * 1000.0).round() as u64,
        });
    });
}

fn spawn_file_info(input: PathBuf, tx: SyncSender<GuiEvent>) {
    thread::spawn(move || {
        let size = std::fs::metadata(&input).map(|m| m.len()).unwrap_or(0);
        let name = input.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
        let _ = tx.send(GuiEvent::FileInfo { name: name.clone(), size, lines: 0, ready: false });
        let file = match File::open(&input) {
            Ok(f) => f,
            Err(_) => return,
        };
        let mut reader = BufReader::with_capacity(256 * 1024, file);
        let mut buf = Vec::new();
        let mut lines = 0u64;
        let mut last = Instant::now();
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Ok(_) => lines += 1,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
            if last.elapsed().as_millis() >= 120 {
                let _ = tx.send(GuiEvent::FileInfo { name: name.clone(), size, lines, ready: false });
                last = Instant::now();
            }
        }
        let _ = tx.send(GuiEvent::FileInfo { name, size, lines, ready: true });
    });
}

// ---------------------------------------------------------------------------
// GUI 状态与窗口过程
// ---------------------------------------------------------------------------

struct PaneState {
    /// 临时结果文件路径（流式写入，完整保留所有命中行）
    store_path: Option<PathBuf>,
    /// GUI 侧只读句柄；None 时按需打开
    store_reader: Option<File>,
    /// 每行在结果文件中的字节偏移（8 字节/行），内存占用与正文长度无关
    offsets: Vec<u64>,
    /// 最近读取的一行缓存（ListView 同一行的 4 列连查）
    cached: Option<(usize, Row)>,
    displayed: usize,
    query_id: u64,
    cancel: Option<Arc<AtomicBool>>,
    running: bool,
}

impl PaneState {
    fn new() -> Self {
        Self {
            store_path: None, store_reader: None, offsets: Vec::new(),
            cached: None, displayed: 0, query_id: 0, cancel: None, running: false,
        }
    }

    fn row(&mut self, index: usize) -> Option<&Row> {
        if self.cached.as_ref().is_some_and(|(i, _)| *i == index) {
            return self.cached.as_ref().map(|(_, r)| r);
        }
        let offset = *self.offsets.get(index)?;
        let reader = self.store_reader.as_mut()?;
        let row = read_row(reader, offset).ok()?;
        self.cached = Some((index, row));
        self.cached.as_ref().map(|(_, r)| r)
    }

    fn reset_store(&mut self) {
        if let Some(path) = self.store_path.take() {
            self.store_reader = None;
            let _ = std::fs::remove_file(&path);
        }
        self.offsets.clear();
        self.cached = None;
        self.displayed = 0;
    }
}

struct AppState {
    panes: [PaneState; 2],
    tx: SyncSender<GuiEvent>,
    rx: Receiver<GuiEvent>,
    file_name: String,
    file_size: u64,
    file_lines: u64,
    file_ready: bool,
    split_ratio: f32,
    dragging_split: bool,
    brush_split: HBRUSH,
    font: HGDIOBJ,
    orig_kw_proc: [isize; 2],
    global_msg: String,
    last_mem_at: Instant,
}

unsafe fn app_of(hwnd: HWND) -> *mut AppState {
    GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState
}

/// 分隔条位于两栏之间的 10px 间隙中部，不覆盖右栏控件
fn splitter_x(w: i32, ratio: f32) -> i32 {
    let avail = (w - 30).max(600);
    10 + ((avail as f32 * ratio) as i32) + 4
}

fn collect_conditions(hwnd: HWND, pane: usize) -> QueryConditions {
    let mut levels = Vec::new();
    for (i, lv) in [Level::Error, Level::Warn, Level::Info, Level::Debug, Level::Trace].into_iter().enumerate() {
        if checked(hwnd, cid(pane, L_LV0 + i as c_int)) { levels.push(lv); }
    }
    let mode = unsafe { SendDlgItemMessageW(hwnd, cid(pane, L_MODE), CB_GETCURSEL, 0, 0) };
    QueryConditions {
        keywords: vec![dlg_text(hwnd, cid(pane, L_KW))],
        keyword_mode_all: mode == 1,
        levels,
        since: dlg_text(hwnd, cid(pane, L_SINCE)),
        until: dlg_text(hwnd, cid(pane, L_UNTIL)),
        regex: dlg_text(hwnd, cid(pane, L_REGEX)),
        exclude: dlg_text(hwnd, cid(pane, L_EXCLUDE)),
        case_insensitive: checked(hwnd, cid(pane, L_CI)),
        utc: checked(hwnd, cid(pane, L_UTC)),
        keep_untimestamped: checked(hwnd, cid(pane, L_UNTIME)),
    }
}

unsafe fn sync_listview(st: &mut AppState, hwnd: HWND, pane: usize) {
    let count = st.panes[pane].offsets.len();
    if count == st.panes[pane].displayed { return; }
    st.panes[pane].displayed = count;
    let lv_count = count.min(i32::MAX as usize);
    SendDlgItemMessageW(hwnd, cid(pane, L_LIST), LVM_SETITEMCOUNT, lv_count, 0);
}

unsafe fn update_file_info(st: &AppState, hwnd: HWND) {
    let lines = if st.file_ready { format!("{} 行", fmt_num(st.file_lines)) } else { "统计中…".into() };
    set_dlg_text(
        hwnd,
        ID_FILE_INFO,
        &format!(
            "文件：{} · {:.1} MiB · {}",
            st.file_name,
            st.file_size as f64 / (1024.0 * 1024.0),
            lines
        ),
    );
}

fn fmt_num(n: u64) -> String {
    n.to_string()
        .as_bytes()
        .rchunks(3)
        .rev()
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(",")
}

fn fmt_mem(bytes: usize) -> String {
    let mib = bytes as f64 / (1024.0 * 1024.0);
    if mib >= 1024.0 {
        format!("{:.2} GiB", mib / 1024.0)
    } else {
        format!("{:.1} MiB", mib)
    }
}

unsafe fn process_working_set() -> Option<usize> {
    let mut pmc = ProcessMemoryCounters {
        cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
        page_fault_count: 0,
        peak_working_set_size: 0,
        working_set_size: 0,
        quota_peak_paged_pool_usage: 0,
        quota_paged_pool_usage: 0,
        quota_peak_non_paged_pool_usage: 0,
        quota_non_paged_pool_usage: 0,
        pagefile_usage: 0,
        peak_pagefile_usage: 0,
    };
    if GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
        Some(pmc.working_set_size)
    } else {
        None
    }
}

unsafe fn set_global_status(st: &mut AppState, hwnd: HWND, msg: &str) {
    st.global_msg = msg.to_string();
    let mem = process_working_set()
        .map(|b| format!(" · 内存占用 {}", fmt_mem(b)))
        .unwrap_or_default();
    set_dlg_text(hwnd, ID_GLOBAL_STATUS, &format!("{msg}{mem}"));
    st.last_mem_at = Instant::now();
}

unsafe fn refresh_memory(st: &mut AppState, hwnd: HWND) {
    if st.last_mem_at.elapsed() < Duration::from_secs(1) {
        return;
    }
    if let Some(bytes) = process_working_set() {
        set_dlg_text(
            hwnd,
            ID_GLOBAL_STATUS,
            &format!("{} · 内存占用 {}", st.global_msg, fmt_mem(bytes)),
        );
    }
    st.last_mem_at = Instant::now();
}

unsafe fn start_query(st: &mut AppState, hwnd: HWND, pane: usize) {
    let path = dlg_text(hwnd, ID_FILE_EDIT).trim().trim_matches('"').to_string();
    let input = PathBuf::from(&path);
    if path.is_empty() || !input.is_file() {
        message_box(hwnd, "请先选择或拖入有效的总 LOG 文件。", MB_ICONERROR);
        return;
    }
    if input.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("gz")) {
        message_box(hwnd, "GUI 按原始字节读取，不支持 .gz 压缩文件；请先解压，或用命令行 `logwash clean -i xxx.log.gz`。", MB_ICONERROR);
        return;
    }
    let cond = collect_conditions(hwnd, pane);
    if let Err(e) = CompiledConditions::compile(&cond) {
        set_dlg_text(hwnd, cid(pane, L_STATUS), &format!("条件错误：{e:#}"));
        return;
    }
    if let Some(cancel) = st.panes[pane].cancel.take() {
        cancel.store(true, Ordering::Relaxed);
    }
    st.panes[pane].query_id += 1;
    st.panes[pane].reset_store();
    st.panes[pane].running = true;
    SendDlgItemMessageW(hwnd, cid(pane, L_LIST), LVM_SETITEMCOUNT, 0, 0);
    set_dlg_text(hwnd, cid(pane, L_DETAIL), "");
    let cancel = Arc::new(AtomicBool::new(false));
    st.panes[pane].cancel = Some(Arc::clone(&cancel));
    set_dlg_text(hwnd, cid(pane, L_STATUS), "全表检索中…");
    spawn_query(
        pane,
        st.panes[pane].query_id,
        PathBuf::from(&path),
        cond,
        cancel,
        st.tx.clone(),
    );
}

unsafe fn stop_query(st: &mut AppState, hwnd: HWND, pane: usize) {
    if let Some(cancel) = st.panes[pane].cancel.take() {
        cancel.store(true, Ordering::Relaxed);
    }
    st.panes[pane].running = false;
    set_dlg_text(hwnd, cid(pane, L_STATUS), "已停止");
}

unsafe fn clear_pane(st: &mut AppState, hwnd: HWND, pane: usize) {
    stop_query(st, hwnd, pane);
    st.panes[pane].reset_store();
    SendDlgItemMessageW(hwnd, cid(pane, L_LIST), LVM_SETITEMCOUNT, 0, 0);
    set_dlg_text(hwnd, cid(pane, L_DETAIL), "");
    set_dlg_text(hwnd, cid(pane, L_STATUS), "就绪 · 无结果");
    for id in [L_KW, L_SINCE, L_UNTIL, L_REGEX, L_EXCLUDE] {
        set_dlg_text(hwnd, cid(pane, id), "");
    }
    for i in 0..5 {
        SendDlgItemMessageW(hwnd, cid(pane, L_LV0 + i), 0x00F1 /* BM_SETCHECK */, 0, 0);
    }
    SendDlgItemMessageW(hwnd, cid(pane, L_MODE), CB_SETCURSEL, 0, 0);
}

unsafe fn selected_rows(hwnd: HWND, pane_state: &mut PaneState, pane: usize) -> Vec<String> {
    let list = GetDlgItem(hwnd, cid(pane, L_LIST));
    if list.is_null() { return Vec::new(); }
    let mut out = Vec::new();
    let mut idx = -1i32;
    loop {
        idx = SendMessageW(list, LVM_GETNEXTITEM, idx as usize, LVNI_SELECTED) as i32;
        if idx < 0 { break; }
        if let Some(r) = pane_state.row(idx as usize) { out.push(r.text.clone()); }
    }
    out
}

/// 复制详情框内任意选中的文本片段（UTF-16 选中区间直接切片，非整行复制）
unsafe fn copy_detail_selection(st: &mut AppState, hwnd: HWND, pane: usize) {
    let edit = GetDlgItem(hwnd, cid(pane, L_DETAIL));
    // EM_GETSEL 使用 LPDWORD（32 位），不能用 usize 否则会写出错误区间
    let mut start = 0u32;
    let mut end = 0u32;
    SendMessageW(
        edit, EM_GETSEL,
        &mut start as *mut u32 as usize,
        &mut end as *mut u32 as isize,
    );
    let start = start as usize;
    let end = end as usize;
    let len = SendMessageW(edit, WM_GETTEXTLENGTH, 0, 0) as usize;
    if len == 0 || start >= end || end > len {
        set_global_status(st, hwnd, "请先在下方详情框中选中要复制的文本片段");
        return;
    }
    let mut buf = vec![0u16; len + 1];
    SendMessageW(edit, WM_GETTEXT, buf.len(), buf.as_mut_ptr() as isize);
    let fragment = String::from_utf16_lossy(&buf[start.min(len)..end.min(len)]);
    let _ = st.tx.send(GuiEvent::Clipboard {
        text: fragment,
        message: "已复制所选文本片段".into(),
    });
}

/// 表格选中行变化时，把完整原始行填入自动换行详情框
unsafe fn sync_detail_selection(st: &mut AppState, hwnd: HWND, pane: usize) {
    let list = GetDlgItem(hwnd, cid(pane, L_LIST));
    let idx = SendMessageW(list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED) as i32;
    let text = if idx >= 0 {
        st.panes[pane].row(idx as usize).map(|r| r.text.as_str()).unwrap_or("").to_string()
    } else {
        String::new()
    };
    set_dlg_text(hwnd, cid(pane, L_DETAIL), &text);
}

unsafe fn drain_events(st: &mut AppState, hwnd: HWND, max_events: usize) {
    let mut n = 0;
    while n < max_events {
        let ev = match st.rx.try_recv() {
            Ok(e) => e,
            Err(_) => break,
        };
        n += 1;
        match ev {
            GuiEvent::StoreReady { pane, query_id, path } => {
                if st.panes[pane].query_id != query_id { continue; }
                st.panes[pane].reset_store();
                match File::open(&path) {
                    Ok(reader) => {
                        st.panes[pane].store_path = Some(path);
                        st.panes[pane].store_reader = Some(reader);
                    }
                    Err(e) => {
                        set_dlg_text(hwnd, cid(pane, L_STATUS), &format!("错误：打开结果缓存失败：{e}"));
                        continue;
                    }
                }
                SendDlgItemMessageW(hwnd, cid(pane, L_LIST), LVM_SETITEMCOUNT, 0, 0);
                set_dlg_text(hwnd, cid(pane, L_DETAIL), "");
            }
            GuiEvent::Rows { pane, query_id, offsets } => {
                if st.panes[pane].query_id != query_id { continue; }
                st.panes[pane].offsets.extend(offsets);
                sync_listview(st, hwnd, pane);
            }
            GuiEvent::Progress { pane, query_id, scanned, matched } => {
                if st.panes[pane].query_id != query_id { continue; }
                set_dlg_text(
                    hwnd,
                    cid(pane, L_STATUS),
                    &format!("全表扫描 {} 行 · 命中 {} 行", fmt_num(scanned), fmt_num(matched)),
                );
            }
            GuiEvent::Done { pane, query_id, scanned, matched, overlong, cancelled, elapsed_ms } => {
                if st.panes[pane].query_id != query_id { continue; }
                st.panes[pane].running = false;
                st.panes[pane].cancel = None;
                sync_listview(st, hwnd, pane);
                let extra = if overlong > 0 {
                    format!(" · 跳过 {} 条超长行(>4MiB)", fmt_num(overlong))
                } else {
                    String::new()
                };
                set_dlg_text(
                    hwnd,
                    cid(pane, L_STATUS),
                    &format!(
                        "{} · 全表扫描 {} 行 · 命中 {} 行 · {} ms{}",
                        if cancelled { "已停止" } else { "完成" },
                        fmt_num(scanned),
                        fmt_num(matched),
                        elapsed_ms,
                        extra
                    ),
                );
            }
            GuiEvent::Error { pane, query_id, message } => {
                if st.panes[pane].query_id != query_id { continue; }
                st.panes[pane].running = false;
                st.panes[pane].cancel = None;
                set_dlg_text(hwnd, cid(pane, L_STATUS), &format!("错误：{message}"));
            }
            GuiEvent::FileInfo { name, size, lines, ready } => {
                st.file_name = name;
                st.file_size = size;
                st.file_lines = lines;
                st.file_ready = ready;
                update_file_info(st, hwnd);
            }
            GuiEvent::Clipboard { text, message } => {
                if text.is_empty() || set_clipboard(&text) {
                    set_global_status(st, hwnd, &message);
                } else {
                    set_global_status(st, hwnd, "剪贴板不可用，请选中表格文本用 Ctrl+C 复制");
                }
            }
        }
    }
}

unsafe fn layout(hwnd: HWND, st: &AppState) {
    let mut rc = Rect { left: 0, top: 0, right: 0, bottom: 0 };
    GetClientRect(hwnd, &mut rc);
    let w = rc.right - rc.left;
    let h = rc.bottom - rc.top;
    let pad = 10;

    // 顶部文件栏
    MoveWindow(GetDlgItem(hwnd, L_LABELS[0]), pad, 10, 54, 24, 1);
    MoveWindow(GetDlgItem(hwnd, ID_FILE_EDIT), pad + 58, 10, (w - 244).max(120), 24, 1);
    MoveWindow(GetDlgItem(hwnd, ID_BROWSE), w - 178, 10, 76, 24, 1);
    MoveWindow(GetDlgItem(hwnd, ID_RELOAD), w - 96, 10, 86, 24, 1);
    MoveWindow(GetDlgItem(hwnd, ID_FILE_INFO), pad, 38, w - pad * 2, 18, 1);

    let top = 62;
    let bottom = h - 26;
    let avail = (w - pad * 3).max(600);
    let split = (avail as f32 * st.split_ratio) as i32;
    let pane_x = [pad, pad * 2 + split];
    let pane_w = [split, avail - split - 6];

    for p in 0..2 {
        let x = pane_x[p];
        let pw = pane_w[p].max(320);
        let y = top;
        let mut cy = y;
        let row_h = 24;
        let gap = 4;

        MoveWindow(GetDlgItem(hwnd, cid(p, L_TITLE)), x, cy, pw, 18, 1);
        cy += 18;
        MoveWindow(GetDlgItem(hwnd, cid(p, L_HINT)), x, cy, pw, 16, 1);
        cy += 18;

        // 关键词 + OR/AND
        let combo_w = 120;
        MoveWindow(GetDlgItem(hwnd, L_LABELS[p * 4 + 1]), x, cy, 46, row_h, 1);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_KW)), x + 48, cy, (pw - 48 - combo_w - 6).max(100), row_h, 1);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_MODE)), x + pw - combo_w, cy, combo_w, row_h, 1);
        cy += row_h + gap;

        // 级别 + 忽略大小写
        let lv_w = 62;
        for i in 0..5 {
            MoveWindow(GetDlgItem(hwnd, cid(p, L_LV0 + i)), x + i * (lv_w + 2), cy, lv_w, row_h, 1);
        }
        MoveWindow(GetDlgItem(hwnd, cid(p, L_CI)), x + 5 * (lv_w + 2), cy, 96, row_h, 1);
        cy += row_h + gap;

        // UTC / 保留无时间行
        MoveWindow(GetDlgItem(hwnd, cid(p, L_UTC)), x, cy, 48, row_h, 1);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_UNTIME)), x + 52, cy, 96, row_h, 1);
        cy += row_h + gap;

        // 起始 / 结束 / 包含正则
        let date_w = 112;
        MoveWindow(GetDlgItem(hwnd, L_LABELS[p * 4 + 2]), x, cy, 22, row_h, 1);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_SINCE)), x + 22, cy, date_w, row_h, 1);
        MoveWindow(GetDlgItem(hwnd, L_LABELS[p * 4 + 3]), x + 26 + date_w, cy, 22, row_h, 1);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_UNTIL)), x + 48 + date_w, cy, date_w, row_h, 1);
        let rx = x + 52 + date_w * 2;
        MoveWindow(GetDlgItem(hwnd, cid(p, L_REGEX)), rx, cy, (pw - (rx - x)).max(80), row_h, 1);
        cy += row_h + gap;

        // 排除正则 + 查询 / 停止 / 清空
        let btn_w = 60;
        let ex_w = (pw - btn_w * 3 - 12).max(80);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_EXCLUDE)), x, cy, ex_w, row_h, 1);
        let bx = x + ex_w + 4;
        MoveWindow(GetDlgItem(hwnd, cid(p, L_RUN)), bx, cy, btn_w, row_h, 1);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_STOP)), bx + btn_w + 4, cy, btn_w, row_h, 1);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_CLEAR)), bx + (btn_w + 4) * 2, cy, btn_w, row_h, 1);
        cy += row_h + gap;

        MoveWindow(GetDlgItem(hwnd, cid(p, L_STATUS)), x, cy, pw, 18, 1);
        cy += 20;

        let bw = 78;
        MoveWindow(GetDlgItem(hwnd, cid(p, L_COPYSEL)), x, cy, bw, row_h, 1);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_COPYALL)), x + bw + 4, cy, bw, row_h, 1);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_EXPTXT)), x + (bw + 4) * 2, cy, bw, row_h, 1);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_EXPCSV)), x + (bw + 4) * 3, cy, bw, row_h, 1);
        cy += row_h + gap;

        let detail_total = 132; // 详情提示 + 可换行只读框
        let list_h = (bottom - cy - detail_total).max(80);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_LIST)), x, cy, pw, list_h, 1);
        SendDlgItemMessageW(hwnd, cid(p, L_LIST), LVM_SETCOLUMNWIDTH, 0, 52);
        SendDlgItemMessageW(hwnd, cid(p, L_LIST), LVM_SETCOLUMNWIDTH, 1, 56);
        SendDlgItemMessageW(hwnd, cid(p, L_LIST), LVM_SETCOLUMNWIDTH, 2, 168);
        let text_w = (pw - 276).max(140);
        SendDlgItemMessageW(hwnd, cid(p, L_LIST), LVM_SETCOLUMNWIDTH, 3, text_w as isize);

        let dy = cy + list_h + 4;
        MoveWindow(GetDlgItem(hwnd, cid(p, L_DETAIL_HINT)), x, dy, (pw - 104).max(120), 18, 1);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_COPYSEL_TEXT)), x + pw - 100, dy, 100, 20, 1);
        MoveWindow(GetDlgItem(hwnd, cid(p, L_DETAIL)), x, dy + 22, pw, 104, 1);
    }
    MoveWindow(GetDlgItem(hwnd, ID_GLOBAL_STATUS), pad, h - 22, w - pad * 2, 18, 1);
}

unsafe fn create_pane(hwnd: HWND, pane: usize, font: HGDIOBJ) {
    let title = if pane == 0 {
        "一次查询（独立检索总 LOG）"
    } else {
        "二次查询（独立检索总 LOG）"
    };
    make_control(hwnd, "STATIC", title, cid(pane, L_TITLE), SS_LEFT | SS_CENTERIMAGE, 0, font);
    make_control(
        hwnd, "STATIC",
        "多关键词用逗号或空格分隔；OR=任一命中 / AND=全部命中；按 Enter 或点「查询」生效",
        cid(pane, L_HINT), SS_LEFT | SS_CENTERIMAGE, 0, font,
    );
    make_control(hwnd, "STATIC", "关键词", L_LABELS[pane * 4 + 1], SS_LEFT | SS_CENTERIMAGE, 0, font);
    make_control(hwnd, "EDIT", "", cid(pane, L_KW), WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, font);

    let combo = make_control(
        hwnd,
        "COMBOBOX",
        "",
        cid(pane, L_MODE),
        WS_TABSTOP | CBS_DROPDOWNLIST,
        0,
        font,
    );
    // 组合框的初始高度决定下拉列表高度，先给足空间并设定行高，避免下拉项挤压重叠
    MoveWindow(combo, 0, 0, 120, 100, 0);
    SendMessageW(combo, CB_ADDSTRING, 0, wide("任一关键词 (OR)").as_ptr() as isize);
    SendMessageW(combo, CB_ADDSTRING, 0, wide("全部关键词 (AND)").as_ptr() as isize);
    SendMessageW(combo, CB_SETITEMHEIGHT, usize::MAX, 20);
    SendMessageW(combo, CB_SETCURSEL, 0, 0);

    for (i, name) in ["ERROR", "WARN", "INFO", "DEBUG", "TRACE"].into_iter().enumerate() {
        make_control(hwnd, "BUTTON", name, cid(pane, L_LV0 + i as c_int), WS_TABSTOP | BS_AUTOCHECKBOX, 0, font);
    }
    make_control(hwnd, "BUTTON", "忽略大小写", cid(pane, L_CI), WS_TABSTOP | BS_AUTOCHECKBOX, 0, font);
    SendDlgItemMessageW(hwnd, cid(pane, L_CI), 0x00F1, 1, 0);
    make_control(hwnd, "BUTTON", "UTC", cid(pane, L_UTC), WS_TABSTOP | BS_AUTOCHECKBOX, 0, font);
    make_control(hwnd, "BUTTON", "无时间行", cid(pane, L_UNTIME), WS_TABSTOP | BS_AUTOCHECKBOX, 0, font);

    make_control(hwnd, "STATIC", "起", L_LABELS[pane * 4 + 2], SS_LEFT | SS_CENTERIMAGE, 0, font);
    make_control(hwnd, "EDIT", "", cid(pane, L_SINCE), WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, font);
    make_control(hwnd, "STATIC", "止", L_LABELS[pane * 4 + 3], SS_LEFT | SS_CENTERIMAGE, 0, font);
    make_control(hwnd, "EDIT", "", cid(pane, L_UNTIL), WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, font);
    make_control(hwnd, "EDIT", "", cid(pane, L_REGEX), WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, font);
    make_control(hwnd, "EDIT", "", cid(pane, L_EXCLUDE), WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, font);

    make_control(hwnd, "BUTTON", "查询", cid(pane, L_RUN), WS_TABSTOP | BS_PUSHBUTTON, 0, font);
    make_control(hwnd, "BUTTON", "停止", cid(pane, L_STOP), WS_TABSTOP | BS_PUSHBUTTON, 0, font);
    make_control(hwnd, "BUTTON", "清空", cid(pane, L_CLEAR), WS_TABSTOP | BS_PUSHBUTTON, 0, font);
    make_control(hwnd, "STATIC", "就绪", cid(pane, L_STATUS), SS_LEFT | SS_CENTERIMAGE, 0, font);
    make_control(hwnd, "BUTTON", "复制选中", cid(pane, L_COPYSEL), WS_TABSTOP | BS_PUSHBUTTON, 0, font);
    make_control(hwnd, "BUTTON", "复制全部", cid(pane, L_COPYALL), WS_TABSTOP | BS_PUSHBUTTON, 0, font);
    make_control(hwnd, "BUTTON", "导出 TXT", cid(pane, L_EXPTXT), WS_TABSTOP | BS_PUSHBUTTON, 0, font);
    make_control(hwnd, "BUTTON", "导出 CSV", cid(pane, L_EXPCSV), WS_TABSTOP | BS_PUSHBUTTON, 0, font);

    let list = make_control(
        hwnd,
        "SysListView32",
        "",
        cid(pane, L_LIST),
        WS_TABSTOP | WS_BORDER | WS_HSCROLL | WS_VSCROLL | LVS_REPORT | LVS_OWNERDATA | LVS_SINGLESEL
            | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER,
        0,
        font,
    );
    SendMessageW(
        list,
        LVM_SETEXTENDEDLISTVIEWSTYLE,
        0,
        LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER,
    );
    for (i, (name, width)) in [
        ("行号", 60),
        ("级别", 58),
        ("时间", 138),
        ("日志内容（完整原始行，可选中复制）", 600),
    ]
    .into_iter()
    .enumerate()
    {
        let mut label = wide(name);
        let mut col = LvColumnW {
            mask: LVCF_WIDTH | LVCF_TEXT | LVCF_SUBITEM,
            fmt: 0,
            cx: width,
            psz_text: label.as_mut_ptr(),
            cch_text_max: 0,
            i_sub_item: i as i32,
            i_image: 0,
            i_order: 0,
            cx_min: 0,
            cx_max: 0,
        };
        SendMessageW(list, LVM_INSERTCOLUMNW, i, &mut col as *mut _ as isize);
    }
    // SysHeader32 是独立子窗口，必须单独设置中文字体，否则表头乱码
    let header = SendMessageW(list, LVM_GETHEADER, 0, 0) as HWND;
    if !header.is_null() {
        SendMessageW(header, WM_SETFONT, font as usize, 1);
    }

    // 选中行详情：自动换行、无缩进、可任意选中片段复制（非整行复制）
    make_control(
        hwnd, "STATIC", "选中行完整内容（自动换行，可任意选中片段复制）",
        cid(pane, L_DETAIL_HINT), SS_LEFT | SS_CENTERIMAGE, 0, font,
    );
    make_control(
        hwnd, "BUTTON", "复制所选文本", cid(pane, L_COPYSEL_TEXT),
        WS_TABSTOP | BS_PUSHBUTTON, 0, font,
    );
    make_control(
        hwnd, "EDIT", "", cid(pane, L_DETAIL),
        WS_TABSTOP | WS_BORDER | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
        WS_EX_CLIENTEDGE, font,
    );
}

unsafe fn handle_notify(st: *mut AppState, _hwnd: HWND, l_param: isize) -> isize {
    let info = l_param as *mut NmLvDispInfoW;
    if (*info).hdr.code != LVN_GETDISPINFOW && (*info).hdr.code != LVN_GETDISPINFOA {
        return 0;
    }
    let pane = (*info).hdr.id_from / 100;
    if pane > 1 { return 0; }
    let state = &mut *st;
    let item = &mut (*info).item;
    if (item.mask & LVIF_TEXT) == 0 || item.psz_text.is_null() || item.cch_text_max <= 0 {
        return 0;
    }
    let Some(row) = state.panes[pane].row(item.i_item as usize) else {
        return 0;
    };
    let line_str = row.line.to_string();
    let lvl_str = row.level.map(|l| l.as_str()).unwrap_or("");
    let s = match item.i_sub_item {
        0 => line_str.as_str(),
        1 => lvl_str,
        2 => row.time.as_str(),
        _ => row.text.as_str(),
    };
    let w: Vec<u16> = OsStr::new(s).encode_wide().chain(Some(0)).collect();
    let cap = item.cch_text_max as usize;
    let n = w.len().min(cap);
    std::ptr::copy_nonoverlapping(w.as_ptr(), item.psz_text, n);
    if n > 0 {
        *item.psz_text.add(n - 1) = 0;
    }
    0
}

/// 关键词输入框子类：按 Enter 直接触发本栏「查询」
unsafe extern "system" fn kw_edit_proc(
    hwnd: HWND,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    if msg == 0x0100 /* WM_KEYDOWN */ && w_param == VK_RETURN {
        let pane = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as usize;
        if pane <= 1 {
            let parent = GetParent(hwnd);
            SendMessageW(parent, WM_COMMAND, cid(pane, L_RUN) as usize, 0);
            return 0;
        }
    }
    let st = app_of(GetParent(hwnd));
    if !st.is_null() {
        let pane = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as usize;
        if pane <= 1 {
            let orig = (*st).orig_kw_proc[pane];
            if orig != 0 {
                return CallWindowProcW(
                    std::mem::transmute::<isize, WNDPROC>(orig),
                    hwnd, msg, w_param, l_param,
                );
            }
        }
    }
    DefWindowProcW(hwnd, msg, w_param, l_param)
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, w_param: usize, l_param: isize) -> isize {
    match msg {
        WM_CREATE => {
            let st = PENDING_STATE;
            PENDING_STATE = null_mut();
            if st.is_null() { return -1; }
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, st as isize);
            let st = &mut *st;
            let font = st.font;
            SendMessageW(hwnd, WM_SETFONT, font as usize, 1);
            make_control(hwnd, "STATIC", "总 LOG：", L_LABELS[0], SS_LEFT | SS_CENTERIMAGE, 0, font);
            make_control(hwnd, "EDIT", "", ID_FILE_EDIT, WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, font);
            make_control(hwnd, "BUTTON", "浏览…", ID_BROWSE, WS_TABSTOP | BS_PUSHBUTTON, 0, font);
            make_control(hwnd, "BUTTON", "重新载入", ID_RELOAD, WS_TABSTOP | BS_PUSHBUTTON, 0, font);
            make_control(hwnd, "STATIC", "", ID_FILE_INFO, SS_LEFT | SS_CENTERIMAGE, 0, font);
            create_pane(hwnd, 0, font);
            create_pane(hwnd, 1, font);
            for p in 0..2 {
                let edit = GetDlgItem(hwnd, cid(p, L_KW));
                SetWindowLongPtrW(edit, GWLP_USERDATA, p as isize);
                st.orig_kw_proc[p] = SetWindowLongPtrW(edit, GWLP_WNDPROC, kw_edit_proc as *const () as isize);
            }
            make_control(hwnd, "STATIC", "就绪", ID_GLOBAL_STATUS, SS_LEFT | SS_CENTERIMAGE, 0, font);
            DragAcceptFiles(hwnd, 1);
            SetTimer(hwnd, TIMER_EVENTS, 40, null_mut());
            layout(hwnd, st);
            set_global_status(st, hwnd, "就绪");
            0
        }
        WM_SIZE => {
            let st = app_of(hwnd);
            if !st.is_null() { layout(hwnd, &*st); }
            0
        }
        WM_PAINT => {
            let mut ps = PaintStruct {
                hdc: null_mut(), f_erase: 0,
                rc_left: 0, rc_top: 0, rc_right: 0, rc_bottom: 0,
                rc_restore_left: 0, rc_restore_top: 0, rc_restore_right: 0, rc_restore_bottom: 0,
                f_inc_update: 0,
            };
            let hdc = BeginPaint(hwnd, &mut ps);
            let st = app_of(hwnd);
            if !st.is_null() {
                let mut rc = Rect { left: 0, top: 0, right: 0, bottom: 0 };
                GetClientRect(hwnd, &mut rc);
                let sx = splitter_x(rc.right - rc.left, (*st).split_ratio);
                let sr = Rect { left: sx, top: 62, right: sx + 2, bottom: rc.bottom - 26 };
                FillRect(hdc, &sr, (*st).brush_split);
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_ERASEBKGND => DefWindowProcW(hwnd, msg, w_param, l_param),
        WM_LBUTTONDOWN => {
            let st = app_of(hwnd);
            if !st.is_null() {
                let x = (l_param & 0xFFFF) as i32;
                let y = ((l_param >> 16) & 0xFFFF) as i32;
                let mut rc = Rect { left: 0, top: 0, right: 0, bottom: 0 };
                GetClientRect(hwnd, &mut rc);
                let sx = splitter_x(rc.right - rc.left, (*st).split_ratio);
                if y >= 62 && (x - sx).abs() <= 6 {
                    (*st).dragging_split = true;
                    SetCapture(hwnd);
                    return 0;
                }
            }
            DefWindowProcW(hwnd, msg, w_param, l_param)
        }
        WM_MOUSEMOVE => {
            let st = app_of(hwnd);
            if !st.is_null() && (*st).dragging_split {
                let x = (l_param & 0xFFFF) as i32;
                let mut rc = Rect { left: 0, top: 0, right: 0, bottom: 0 };
                GetClientRect(hwnd, &mut rc);
                let avail = (rc.right - rc.left - 30).max(600) as f32;
                let ratio = (x as f32 - 14.0) / avail;
                (*st).split_ratio = ratio.clamp(0.25, 0.75);
                layout(hwnd, &*st);
                InvalidateRect(hwnd, null(), 1);
                return 0;
            }
            0
        }
        WM_LBUTTONUP => {
            let st = app_of(hwnd);
            if !st.is_null() && (*st).dragging_split {
                (*st).dragging_split = false;
                ReleaseCapture();
                return 0;
            }
            0
        }
        WM_DROPFILES => {
            let h_drop = w_param as HDROP;
            let count = DragQueryFileW(h_drop, 0xFFFF_FFFF, null_mut(), 0);
            if count >= 1 {
                let len = DragQueryFileW(h_drop, 0, null_mut(), 0) + 1;
                let mut buf = vec![0u16; len as usize];
                DragQueryFileW(h_drop, 0, buf.as_mut_ptr(), len);
                let path = from_wide(&buf);
                set_dlg_text(hwnd, ID_FILE_EDIT, path.trim());
                let st = app_of(hwnd);
                if !st.is_null() {
                    spawn_file_info(PathBuf::from(path.trim()), (*st).tx.clone());
                    set_global_status(&mut *st, hwnd, "已载入拖入的 LOG 文件，可在两栏独立查询");
                }
            }
            DragFinish(h_drop);
            0
        }
        WM_COMMAND => {
            let id = (w_param & 0xFFFF) as c_int;
            let notify_code = (w_param >> 16) & 0xFFFF;
            let st = app_of(hwnd);
            if st.is_null() || notify_code != 0 { return 0; } // 仅处理 BN_CLICKED
            match id {
                ID_BROWSE => {
                    if let Some(path) = browse_file(hwnd, false, "选择总 LOG 文件", "日志文件 (*.log;*.txt;*.gz)\0*.log;*.txt;*.gz\0所有文件 (*.*)\0*.*\0\0", "") {
                        set_dlg_text(hwnd, ID_FILE_EDIT, &path);
                        spawn_file_info(PathBuf::from(&path), (*st).tx.clone());
                        set_global_status(&mut *st, hwnd, "已选择总 LOG 文件，可在两栏独立查询");
                    }
                }
                ID_RELOAD => {
                    let path = dlg_text(hwnd, ID_FILE_EDIT);
                    spawn_file_info(PathBuf::from(path.trim().trim_matches('"')), (*st).tx.clone());
                }
                _ => {
                    if let Some((pane, local)) = pane_from_cid(id) {
                        match local {
                            L_RUN => start_query(&mut *st, hwnd, pane),
                            L_STOP => stop_query(&mut *st, hwnd, pane),
                            L_CLEAR => clear_pane(&mut *st, hwnd, pane),
                            L_COPYSEL_TEXT => copy_detail_selection(&mut *st, hwnd, pane),
                            L_COPYSEL | L_COPYALL => {
                                let state = &mut *st;
                                let outcome: std::result::Result<(String, u64), String> = {
                                    let p = &mut state.panes[pane];
                                    if local == L_COPYSEL {
                                        let lines = selected_rows(hwnd, p, pane);
                                        let bytes: usize = lines.iter().map(|s| s.len() + 2).sum();
                                        if bytes == 0 {
                                            Err("没有可复制的行".into())
                                        } else if bytes > MAX_CLIPBOARD_BYTES {
                                            Err(format!("所选内容约 {}，超过剪贴板上限，请使用「导出 TXT / CSV」", fmt_mem(bytes)))
                                        } else {
                                            Ok((lines.join("\r\n"), lines.len() as u64))
                                        }
                                    } else {
                                        match p.store_path.clone() {
                                            Some(path) => match File::open(&path) {
                                                Ok(mut reader) => {
                                                    let mut text = String::new();
                                                    let mut count = 0u64;
                                                    let mut too_big = false;
                                                    for &off in &p.offsets {
                                                        if let Ok(row) = read_row(&mut reader, off) {
                                                            if text.len() + row.text.len() + 2 > MAX_CLIPBOARD_BYTES {
                                                                too_big = true;
                                                                break;
                                                            }
                                                            if count > 0 { text.push_str("\r\n"); }
                                                            text.push_str(&row.text);
                                                            count += 1;
                                                        }
                                                    }
                                                    if too_big {
                                                        Err(format!("结果超过剪贴板物理上限 {}，请使用「导出 TXT / CSV」", fmt_mem(MAX_CLIPBOARD_BYTES)))
                                                    } else if count == 0 {
                                                        Err("没有可复制的行".into())
                                                    } else {
                                                        Ok((text, count))
                                                    }
                                                }
                                                Err(e) => Err(format!("读取结果缓存失败：{e}")),
                                            },
                                            None => Err("没有可复制的行".into()),
                                        }
                                    }
                                };
                                match outcome {
                                    Ok((text, count)) => {
                                        let _ = state.tx.send(GuiEvent::Clipboard {
                                            text,
                                            message: format!("已复制 {} 行完整原始日志", fmt_num(count)),
                                        });
                                    }
                                    Err(msg) => set_global_status(state, hwnd, &msg),
                                }
                            }
                            L_EXPTXT | L_EXPCSV => {
                                let state = &mut *st;
                                let store_path = state.panes[pane].store_path.clone();
                                let count = state.panes[pane].offsets.len() as u64;
                                if count == 0 {
                                    set_global_status(state, hwnd, "没有可导出的数据");
                                } else if let Some(spath) = store_path {
                                    if let Some(dest) = browse_file(
                                        hwnd,
                                        true,
                                        "导出结果",
                                        if local == L_EXPTXT { "文本文件 (*.txt)\0*.txt\0\0" } else { "CSV 文件 (*.csv)\0*.csv\0\0" },
                                        if local == L_EXPTXT { "result.txt" } else { "result.csv" },
                                    ) {
                                        // 后台顺序读临时结果文件、流式写出，O(1) 内存，不复制结果集
                                        let is_csv = local == L_EXPCSV;
                                        let tx = state.tx.clone();
                                        thread::spawn(move || {
                                            use std::io::Write;
                                            let esc = |s: &str| -> String {
                                                if s.contains([',', '"', '\n', '\r']) {
                                                    format!("\"{}\"", s.replace('"', "\"\""))
                                                } else { s.to_string() }
                                            };
                                            let write_all = || -> std::io::Result<u64> {
                                                let mut reader = File::open(&spath)?;
                                                let file = std::fs::File::create(&dest)?;
                                                let mut w = BufWriter::with_capacity(256 * 1024, file);
                                                if is_csv { w.write_all(b"line,level,timestamp,text\r\n")?; }
                                                let mut n = 0u64;
                                                while let Some(r) = read_next_row(&mut reader)? {
                                                    if is_csv {
                                                        writeln!(
                                                            w, "{},{},{},{}",
                                                            r.line,
                                                            r.level.map(|l| l.as_str()).unwrap_or(""),
                                                            esc(&r.time),
                                                            esc(&r.text)
                                                        )?;
                                                    } else {
                                                        w.write_all(r.text.as_bytes())?;
                                                        w.write_all(b"\r\n")?;
                                                    }
                                                    n += 1;
                                                }
                                                w.flush()?;
                                                Ok(n)
                                            };
                                            let msg = match write_all() {
                                                Ok(n) => format!("已流式导出 {} 行到 {}", fmt_num(n), dest),
                                                Err(e) => format!("导出失败：{e}"),
                                            };
                                            let _ = tx.send(GuiEvent::Clipboard { text: String::new(), message: msg });
                                        });
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            0
        }
        WM_NOTIFY => {
            let st = app_of(hwnd);
            if st.is_null() { return 0; }
            let hdr = l_param as *const NmHdr;
            if !hdr.is_null() {
                let pane = (*hdr).id_from / 100;
                if pane <= 1
                    && (*hdr).id_from == cid(pane, L_LIST) as usize
                    && ((*hdr).code == LVN_ITEMCHANGED || (*hdr).code == NM_CLICK)
                {
                    sync_detail_selection(&mut *st, hwnd, pane);
                }
            }
            handle_notify(st, hwnd, l_param)
        }
        WM_TIMER => {
            if w_param == TIMER_EVENTS {
                let st = app_of(hwnd);
                if !st.is_null() {
                    drain_events(&mut *st, hwnd, 16);
                    refresh_memory(&mut *st, hwnd);
                }
            }
            0
        }
        WM_DESTROY => {
            let st = app_of(hwnd);
            if !st.is_null() {
                if let Some(c) = &(*st).panes[0].cancel { c.store(true, Ordering::Relaxed); }
                if let Some(c) = &(*st).panes[1].cancel { c.store(true, Ordering::Relaxed); }
                (*st).panes[0].reset_store();
                (*st).panes[1].reset_store();
                DeleteObject((*st).brush_split as HGDIOBJ);
                DeleteObject((*st).font);
                let _ = Box::from_raw(st);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, w_param, l_param),
    }
}

static mut PENDING_STATE: *mut AppState = null_mut();

/// 显示原生 Windows GUI 双栏查询窗口，关闭后返回。
pub fn run_gui(initial_input: Option<PathBuf>) -> Result<()> {
    unsafe {
        SetProcessDPIAware();
        let h_instance = GetModuleHandleW(null());
        let cls_name = wide("LogWashNativeGui");
        let title = wide("logwash · Windows 原生双栏日志查询（单文件版）");
        let brush = CreateSolidBrush(0x0025_3651);
        let face = wide("Microsoft YaHei UI");
        let font = CreateFontW(
            -12, 0, 0, 0, 400, 0, 0, 0,
            DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, face.as_ptr(),
        );
        let font = if font.is_null() { GetStockObject(DEFAULT_GUI_FONT) } else { font };
        let wc = WndClassExW {
            cb_size: std::mem::size_of::<WndClassExW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            wnd_proc,
            cls_extra: 0,
            win_extra: 0,
            h_instance,
            h_icon: null_mut(),
            h_cursor: LoadCursorW(null_mut(), IDC_ARROW),
            h_brush: (COLOR_WINDOW + 1) as HBRUSH,
            lpsz_menu_name: null(),
            lpsz_class_name: cls_name.as_ptr(),
            h_icon_sm: null_mut(),
        };
        RegisterClassExW(&wc);

        // 有界通道：扫描线程不会越过 GUI 消费速度无限堆积，杜绝高命中率下的 OOM
        let (tx, rx) = mpsc::sync_channel::<GuiEvent>(64);
        let state = Box::new(AppState {
            panes: [PaneState::new(), PaneState::new()],
            tx,
            rx,
            file_name: String::new(),
            file_size: 0,
            file_lines: 0,
            file_ready: false,
            split_ratio: 0.5,
            dragging_split: false,
            brush_split: brush,
            font,
            orig_kw_proc: [0, 0],
            global_msg: "就绪".into(),
            last_mem_at: Instant::now(),
        });
        PENDING_STATE = Box::into_raw(state);
        let hwnd = CreateWindowExW(
            WS_EX_ACCEPTFILES,
            cls_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1360,
            800,
            null_mut(),
            null_mut(),
            h_instance,
            null_mut(),
        );
        if hwnd.is_null() {
            let _ = Box::from_raw(PENDING_STATE);
            PENDING_STATE = null_mut();
            anyhow::bail!("创建 Windows GUI 窗口失败");
        }
        if let Some(path) = initial_input {
            set_dlg_text(hwnd, ID_FILE_EDIT, &path.to_string_lossy());
            spawn_file_info(path, (*app_of(hwnd)).tx.clone());
        } else {
            set_global_status(&mut *app_of(hwnd), hwnd, "请点击「浏览…」选择或直接把总 LOG 文件拖入窗口；两栏完全独立");
        }
        ShowWindow(hwnd, SW_SHOWNORMAL);
        UpdateWindow(hwnd);

        let mut msg = Msg {
            hwnd: null_mut(), message: 0, w_param: 0, l_param: 0, time: 0, pt_x: 0, pt_y: 0,
        };
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pane_control_id_mapping() {
        assert_eq!(pane_from_cid(cid(0, L_RUN)), Some((0, L_RUN)));
        assert_eq!(pane_from_cid(cid(1, L_RUN)), Some((1, L_RUN)));
        assert_eq!(pane_from_cid(cid(0, L_KW)), Some((0, L_KW)));
        assert_eq!(pane_from_cid(cid(1, L_LIST)), Some((1, L_LIST)));
        assert_eq!(pane_from_cid(ID_FILE_EDIT), None);
        assert_eq!(pane_from_cid(ID_BROWSE), None);
    }

    #[test]
    fn decode_gbk_and_utf8_lines() {
        let gbk = [
            0xB8, 0xFC, 0xD0, 0xC2, 0xD7, 0xA2, 0xB2, 0xE1, 0xBB, 0xB7,
            0xBE, 0xB3, 0xB5, 0xC4, 0xB2, 0xFA, 0xC6, 0xB7, 0xD0, 0xC5, 0xCF, 0xA2,
        ];
        assert_eq!(decode_line(&gbk), "更新注册环境的产品信息");
        assert_eq!(decode_line("中文 UTF-8 日志".as_bytes()), "中文 UTF-8 日志");
    }

    #[test]
    fn scan_large_file_streaming() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("large.log");
        {
            let mut w = BufWriter::new(File::create(&path).unwrap());
            for i in 0..200_000u64 {
                writeln!(w, "[2026-11-09 13:22:59.452][{}] 更新注册环境的产品信息 seq={}", i, i).unwrap();
            }
            w.flush().unwrap();
        }
        let cond = CompiledConditions::compile(&QueryConditions {
            keywords: vec!["seq=19999".into()],
            keyword_mode_all: false,
            levels: Vec::new(),
            since: String::new(),
            until: String::new(),
            regex: String::new(),
            exclude: String::new(),
            case_insensitive: false,
            utc: false,
            keep_untimestamped: false,
        })
        .unwrap();
        let mut reader = BufReader::with_capacity(256 * 1024, File::open(&path).unwrap());
        let mut buf = Vec::new();
        let mut line_no = 0u64;
        let mut matched = 0u64;
        loop {
            buf.clear();
            if reader.read_until(b'\n', &mut buf).unwrap() == 0 { break; }
            line_no += 1;
            let text = decode_line(strip_eol(&buf));
            if cond.matches(&text, &[]).is_some() { matched += 1; }
        }
        assert_eq!(line_no, 200_000);
        assert_eq!(matched, 11, "seq=19999..199999 共 11 行");
    }

    #[test]
    fn disk_row_store_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rows.bin");
        let rows = vec![
            Row { line: 1, level: Some(Level::Info), time: "2026-11-09 09:42:37.933".into(), text: "中文 GBK/UTF-8 测试行".into() },
            Row { line: 2, level: None, time: "—".into(), text: "second line, with comma".into() },
        ];
        let mut offsets = Vec::new();
        {
            let mut w = BufWriter::new(File::create(&path).unwrap());
            for r in &rows {
                offsets.push(w.stream_position().unwrap());
                write_row(&mut w, r).unwrap();
            }
            w.flush().unwrap();
        }
        let mut reader = File::open(&path).unwrap();
        for (i, off) in offsets.iter().enumerate() {
            let got = read_row(&mut reader, *off).unwrap();
            assert_eq!(got.line, rows[i].line);
            assert_eq!(got.level, rows[i].level);
            assert_eq!(got.time, rows[i].time);
            assert_eq!(got.text, rows[i].text);
        }
        let mut seq = File::open(&path).unwrap();
        let mut count = 0;
        while let Some(r) = read_next_row(&mut seq).unwrap() {
            assert_eq!(r.text, rows[count].text);
            count += 1;
        }
        assert_eq!(count, rows.len());
    }

    #[test]
    fn disk_row_store_many_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("many.bin");
        let n = 100_000u64;
        {
            let mut w = BufWriter::with_capacity(64 * 1024, File::create(&path).unwrap());
            for i in 0..n {
                write_row(&mut w, &Row {
                    line: i + 1,
                    level: Some(Level::Warn),
                    time: "2026-11-09 09:42:37.933".into(),
                    text: format!("seq={i} 中文内容测试"),
                }).unwrap();
            }
            w.flush().unwrap();
        }
        let mut reader = File::open(&path).unwrap();
        let mut count = 0u64;
        while let Some(r) = read_next_row(&mut reader).unwrap() {
            assert_eq!(r.line, count + 1);
            assert!(r.text.contains("中文内容测试"));
            count += 1;
        }
        assert_eq!(count, n);
    }

    #[test]
    fn malformed_lines_never_panic_or_misclassify() {
        let cond = CompiledConditions::compile(&QueryConditions {
            keywords: Vec::new(), keyword_mode_all: false, levels: Vec::new(),
            since: String::new(), until: String::new(), regex: String::new(),
            exclude: String::new(), case_insensitive: false, utc: false,
            keep_untimestamped: false,
        })
        .unwrap();
        let mut gbk = vec![0x5B, 0x32, 0x30, 0x32, 0x36, 0x2D, 0x31, 0x31, 0x2D, 0x30, 0x39];
        gbk.extend_from_slice(&[0xB8, 0xFC, 0xD0, 0xC2, 0xFF, 0xFE, 0x00, 0x80]);
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![0x00],
            b"\r\n".to_vec(),
            b"   \t  ".to_vec(),
            vec![0xFF; 64],
            vec![0x80, 0x81, 0xFE, 0xFF],
            gbk,
            b"2026-11-09T09:42:37.933387+08:00  \x00 ERROR \xFF\xFE".to_vec(),
            b"9999999999999999999999999999 ERROR huge epoch".to_vec(),
            format!("{} ERROR after utf8 boundary", "x".repeat(511)).into_bytes(),
            format!("{}中文 ERROR", "y".repeat(512)).into_bytes(),
            vec![b'A'; 4 * 1024 * 1024 + 10],
        ];
        for (i, raw) in cases.iter().enumerate() {
            let text = decode_line(raw);
            let _ = cond.matches(&text, &[]);
            let _ = extract_level(&text);
            let _ = extract_time_smart(&text, false);
            assert!(text.len() <= raw.len() * 4 + 16, "case {i} decoded unexpectedly");
        }
        // 级别结构化提取在畸形行上的确定性
        assert_eq!(extract_level("2026-11-09T09:42:37.933387+08:00  ERROR 注册被拒绝\0"), Some(Level::Error));
        assert_eq!(extract_level("9999999999999999999999999999 ERROR huge epoch"), None);
        assert_eq!(extract_level("x".repeat(511).as_str()), None);
    }

    #[test]
    fn agent_log_iso_time_and_chinese() {
        let line = "2026-11-09T09:42:37.933387+08:00  INFO 温度增强: lhm helper = C:\\Users\\jingyu\\Desktop\\DFM\\lhm-helper\\read-sensors.ps1";
        let text = decode_line(line.as_bytes());
        assert!(text.contains("温度增强"));
        let cond = CompiledConditions::compile(&QueryConditions {
            keywords: Vec::new(), keyword_mode_all: false, levels: Vec::new(),
            since: String::new(), until: String::new(), regex: String::new(),
            exclude: String::new(), case_insensitive: false, utc: false,
            keep_untimestamped: false,
        })
        .unwrap();
        let (_, time) = cond.matches(&text, &[]).unwrap();
        assert_eq!(time, "2026-11-09 09:42:37.933", "{time}");
    }
}
