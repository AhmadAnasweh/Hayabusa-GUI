//! Notification-area icon of the launcher: left click opens the UI, right click shows Open / Quit. Runs the
//! window message loop on the main thread until the server stops (`request_exit`) or the analyst quits.

use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const WM_TRAY: u32 = WM_APP + 1;
const WM_EXIT: u32 = WM_APP + 2;
const CMD_OPEN: usize = 1;
const CMD_QUIT: usize = 2;

static HWND_MAIN: AtomicIsize = AtomicIsize::new(0);
static ACTIONS: OnceLock<(Box<dyn Fn() + Send + Sync>, Box<dyn Fn() + Send + Sync>)> = OnceLock::new();
static TASKBAR_CREATED: AtomicIsize = AtomicIsize::new(0);
static PORT: AtomicIsize = AtomicIsize::new(0);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn copy_into(dst: &mut [u16], s: &str) {
    let w: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
    dst[..w.len()].copy_from_slice(&w);
    dst[w.len()] = 0;
}

unsafe fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid
}

unsafe fn add_icon(hwnd: HWND, balloon: bool) {
    let mut nid = icon_data(hwnd);
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY;
    let hinst = GetModuleHandleW(std::ptr::null());
    // icon 1 of the executable's resources (app.rc), else the standard application icon
    let mut icon = LoadIconW(hinst, 1 as _);
    if icon.is_null() {
        icon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
    }
    nid.hIcon = icon;
    copy_into(&mut nid.szTip, &format!("Hayabusa GUI (127.0.0.1:{}) - click to open", PORT.load(Ordering::Relaxed)));
    if balloon {
        nid.uFlags |= NIF_INFO;
        copy_into(&mut nid.szInfoTitle, "Hayabusa GUI is running");
        copy_into(&mut nid.szInfo, "It opened in your browser. Click this icon to open it again; right-click to quit.");
        nid.dwInfoFlags = 1; // NIIF_INFO
    }
    Shell_NotifyIconW(NIM_ADD, &nid);
}

unsafe fn show_menu(hwnd: HWND) {
    let menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, CMD_OPEN, wide("Open Hayabusa GUI in the browser").as_ptr());
    AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
    AppendMenuW(menu, MF_STRING, CMD_QUIT, wide("Quit Hayabusa GUI").as_ptr());
    let mut pt = POINT { x: 0, y: 0 };
    GetCursorPos(&mut pt);
    // required so the menu closes when the user clicks elsewhere
    SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, pt.x, pt.y, 0, hwnd, std::ptr::null()) as usize;
    DestroyMenu(menu);
    if let Some((open, quit)) = ACTIONS.get() {
        match cmd {
            CMD_OPEN => open(),
            CMD_QUIT => {
                quit();
                DestroyWindow(hwnd);
            }
            _ => {}
        }
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY => {
            let ev = (lp & 0xffff) as u32;
            if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
                if let Some((open, _)) = ACTIONS.get() {
                    open();
                }
            } else if ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU {
                show_menu(hwnd);
            }
            0
        }
        WM_EXIT => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            let nid = icon_data(hwnd);
            Shell_NotifyIconW(NIM_DELETE, &nid);
            PostQuitMessage(0);
            0
        }
        m if m != 0 && m as isize == TASKBAR_CREATED.load(Ordering::Relaxed) => {
            // Explorer restarted: the icon must be added again
            add_icon(hwnd, false);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

/// Ask the message loop to end (from any thread).
pub fn request_exit() {
    let h = HWND_MAIN.load(Ordering::SeqCst);
    if h != 0 {
        unsafe {
            PostMessageW(h as HWND, WM_EXIT, 0, 0);
        }
    }
}

/// Show the icon and run the message loop until the window is destroyed.
pub fn run(port: u16, open: Box<dyn Fn() + Send + Sync>, quit: Box<dyn Fn() + Send + Sync>) {
    let _ = ACTIONS.set((open, quit));
    PORT.store(port as isize, Ordering::Relaxed);
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let class = wide("HayabusaGUITray");
        let mut wc: WNDCLASSW = std::mem::zeroed();
        wc.lpfnWndProc = Some(wndproc);
        wc.hInstance = hinst;
        wc.lpszClassName = class.as_ptr();
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(0, class.as_ptr(), wide("Hayabusa GUI").as_ptr(), WS_OVERLAPPED, 0, 0, 0, 0, std::ptr::null_mut(), std::ptr::null_mut(), hinst, std::ptr::null());
        if hwnd.is_null() {
            return;
        }
        HWND_MAIN.store(hwnd as isize, Ordering::SeqCst);
        TASKBAR_CREATED.store(RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()) as isize, Ordering::Relaxed);
        add_icon(hwnd, true);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        HWND_MAIN.store(0, Ordering::SeqCst);
    }
}
