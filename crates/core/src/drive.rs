//! Storage facts for choosing where a case lives: what kind of drive a folder is on (NVMe, SATA SSD, hard
//! disk, USB, network), its model and free space, and the computer's memory. Read from Windows directly
//! (volume and storage-property queries): no child process, no console window, no administrator rights.

use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Serialize, Clone, Debug, Default)]
pub struct DriveInfo {
    /// volume root, e.g. `D:\`
    pub root: String,
    /// nvme | ssd | hdd | usb | removable | network | unknown
    pub kind: String,
    /// for people: "NVMe SSD", "SATA SSD", "hard disk", …
    pub label: String,
    pub model: String,
    pub free_bytes: u64,
    pub total_bytes: u64,
    /// NVMe or SSD: random reads and writes are fast
    pub fast: bool,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Memory {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// The nearest existing folder at or above `p` (a case location is often typed before it exists).
fn existing_ancestor(p: &Path) -> Option<PathBuf> {
    p.ancestors().find(|a| !a.as_os_str().is_empty() && a.exists()).map(|a| a.to_path_buf())
}

#[cfg(windows)]
mod win {
    use super::*;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BusTypeNvme, BusTypeSata, BusTypeUsb, CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumePathNameW,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceProperty, StorageDeviceSeekPenaltyProperty, DEVICE_SEEK_PENALTY_DESCRIPTOR, IOCTL_STORAGE_QUERY_PROPERTY,
        STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    };
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_REMOTE: u32 = 4;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn volume_root(p: &Path) -> Option<String> {
        let existing = existing_ancestor(p)?;
        let w = wide(&existing.to_string_lossy());
        let mut buf = [0u16; 1024];
        let ok = unsafe { GetVolumePathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if ok == 0 {
            return None;
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(0);
        Some(String::from_utf16_lossy(&buf[..n]))
    }

    /// (bus type, product id, incurs seek penalty) of the physical device behind a drive letter.
    fn device_props(letter: char) -> Option<(i32, String, Option<bool>)> {
        let path = wide(&format!(r"\\.\{letter}:"));
        // access 0: device metadata only, works without administrator rights
        let h = unsafe { CreateFileW(path.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return None;
        }
        let query = |id| STORAGE_PROPERTY_QUERY { PropertyId: id, QueryType: PropertyStandardQuery, AdditionalParameters: [0] };
        // device descriptor: bus type and product id (u64 buffer keeps the struct aligned)
        let mut buf = vec![0u64; 128];
        let mut got = 0u32;
        let q = query(StorageDeviceProperty);
        let ok = unsafe {
            DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q as *const _ as *const _, std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32, buf.as_mut_ptr() as *mut _, (buf.len() * 8) as u32, &mut got, std::ptr::null_mut())
        };
        let (bus, model) = if ok != 0 && got as usize >= std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
            let d = unsafe { &*(buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
            let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, (got as usize).min(buf.len() * 8)) };
            let off = d.ProductIdOffset as usize;
            let model = if off > 0 && off < bytes.len() {
                let end = bytes[off..].iter().position(|&b| b == 0).map(|e| off + e).unwrap_or(bytes.len());
                String::from_utf8_lossy(&bytes[off..end]).trim().to_string()
            } else {
                String::new()
            };
            (d.BusType, model)
        } else {
            (0, String::new())
        };
        let mut sp = DEVICE_SEEK_PENALTY_DESCRIPTOR { Version: 0, Size: 0, IncursSeekPenalty: false };
        let q = query(StorageDeviceSeekPenaltyProperty);
        let ok = unsafe {
            DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q as *const _ as *const _, std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32, &mut sp as *mut _ as *mut _, std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32, &mut got, std::ptr::null_mut())
        };
        unsafe { CloseHandle(h) };
        Some((bus, model, if ok != 0 { Some(sp.IncursSeekPenalty) } else { None }))
    }

    pub fn info(p: &Path) -> Option<DriveInfo> {
        let root = volume_root(p)?;
        let wroot = wide(&root);
        let (mut free, mut total) = (0u64, 0u64);
        unsafe { GetDiskFreeSpaceExW(wroot.as_ptr(), &mut free, &mut total, std::ptr::null_mut()) };
        let dtype = unsafe { GetDriveTypeW(wroot.as_ptr()) };
        let letter = root.chars().next().filter(|c| c.is_ascii_alphabetic() && root.get(1..3) == Some(":\\"));
        let (kind, label, model) = match dtype {
            DRIVE_REMOTE => ("network", "network drive".to_string(), String::new()),
            DRIVE_REMOVABLE => ("removable", "removable drive".to_string(), String::new()),
            DRIVE_FIXED => match letter.and_then(device_props) {
                Some((bus, model, _)) if bus == BusTypeNvme => ("nvme", "NVMe SSD".to_string(), model),
                Some((bus, model, _)) if bus == BusTypeUsb => ("usb", "USB drive".to_string(), model),
                Some((bus, model, Some(false))) => ("ssd", if bus == BusTypeSata { "SATA SSD".to_string() } else { "SSD".to_string() }, model),
                Some((_, model, Some(true))) => ("hdd", "hard disk".to_string(), model),
                Some((_, model, None)) => ("unknown", "local drive".to_string(), model),
                None => ("unknown", "local drive".to_string(), String::new()),
            },
            _ => ("unknown", "drive".to_string(), String::new()),
        };
        Some(DriveInfo { root, kind: kind.into(), label, model, free_bytes: free, total_bytes: total, fast: kind == "nvme" || kind == "ssd" })
    }

    pub fn all() -> Vec<DriveInfo> {
        let mask = unsafe { GetLogicalDrives() };
        (0..26u8)
            .filter(|i| mask & (1 << i) != 0)
            .filter_map(|i| {
                let root = format!("{}:\\", (b'A' + i) as char);
                let t = unsafe { GetDriveTypeW(wide(&root).as_ptr()) };
                if t == DRIVE_FIXED || t == DRIVE_REMOTE || t == DRIVE_REMOVABLE { info(Path::new(&root)) } else { None }
            })
            .collect()
    }

    pub fn memory() -> Memory {
        let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
        m.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if unsafe { GlobalMemoryStatusEx(&mut m) } == 0 {
            return Memory::default();
        }
        Memory { total_bytes: m.ullTotalPhys, available_bytes: m.ullAvailPhys }
    }
}

/// The drive a folder is on (the nearest existing parent is used for a folder not created yet).
pub fn info(p: &Path) -> Option<DriveInfo> {
    #[cfg(windows)]
    {
        win::info(p)
    }
    #[cfg(not(windows))]
    {
        let _ = p;
        None
    }
}

/// Every local, removable and network drive with its kind and free space.
pub fn all() -> Vec<DriveInfo> {
    #[cfg(windows)]
    {
        win::all()
    }
    #[cfg(not(windows))]
    {
        vec![]
    }
}

pub fn memory() -> Memory {
    #[cfg(windows)]
    {
        win::memory()
    }
    #[cfg(not(windows))]
    {
        Memory::default()
    }
}
