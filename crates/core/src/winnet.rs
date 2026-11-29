//! The only network code of the tool: HTTPS GET through WinHTTP (Windows' own TLS, certificate store and
//! proxy settings, so no TLS library is bundled), and Windows DPAPI to keep API keys encrypted for the
//! current Windows account. Used by the optional threat-intelligence lookups only.

use anyhow::{bail, Result};

/// Response of one request: HTTP status, body and the headers that matter for rate limits.
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    pub retry_after: Option<u64>,
}

struct Url {
    secure: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_url(u: &str) -> Result<Url> {
    let (secure, rest) = if let Some(r) = u.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = u.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("unsupported URL {u}");
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => (h.to_string(), p.parse()?),
        _ => (hostport.to_string(), if secure { 443 } else { 80 }),
    };
    Ok(Url { secure, host, port, path: path.to_string() })
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use windows_sys::Win32::Networking::WinHttp::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    struct H(*mut c_void);
    impl Drop for H {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { WinHttpCloseHandle(self.0) };
            }
        }
    }
    fn last_error(what: &str) -> anyhow::Error {
        let code = std::io::Error::last_os_error();
        anyhow::anyhow!("{what}: {code}")
    }

    pub fn get(url: &str, headers: &[(&str, &str)], timeout_ms: i32) -> Result<Response> {
        let u = parse_url(url)?;
        unsafe {
            let agent = w("Hayabusa-GUI");
            let session = H(WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, std::ptr::null(), std::ptr::null(), 0));
            if session.0.is_null() {
                return Err(last_error("WinHttpOpen"));
            }
            WinHttpSetTimeouts(session.0, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
            let host = w(&u.host);
            let conn = H(WinHttpConnect(session.0, host.as_ptr(), u.port, 0));
            if conn.0.is_null() {
                return Err(last_error("connect"));
            }
            let verb = w("GET");
            let path = w(&u.path);
            let flags = if u.secure { WINHTTP_FLAG_SECURE } else { 0 };
            let req = H(WinHttpOpenRequest(conn.0, verb.as_ptr(), path.as_ptr(), std::ptr::null(), std::ptr::null(), std::ptr::null(), flags));
            if req.0.is_null() {
                return Err(last_error("open request"));
            }
            let hdr: String = headers.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
            let hdr_w: Vec<u16> = hdr.encode_utf16().collect();
            let ok = WinHttpSendRequest(req.0, if hdr_w.is_empty() { std::ptr::null() } else { hdr_w.as_ptr() }, hdr_w.len() as u32, std::ptr::null(), 0, 0, 0);
            if ok == 0 {
                return Err(last_error("send"));
            }
            if WinHttpReceiveResponse(req.0, std::ptr::null_mut()) == 0 {
                return Err(last_error("receive"));
            }
            let mut status: u32 = 0;
            let mut len: u32 = 4;
            WinHttpQueryHeaders(req.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, std::ptr::null(), &mut status as *mut u32 as *mut c_void, &mut len, std::ptr::null_mut());
            // Retry-After (seconds), when the service sends it
            let mut retry_after = None;
            {
                let name = w("Retry-After");
                let mut buf = [0u16; 64];
                let mut blen: u32 = (buf.len() * 2) as u32;
                if WinHttpQueryHeaders(req.0, WINHTTP_QUERY_CUSTOM, name.as_ptr(), buf.as_mut_ptr() as *mut c_void, &mut blen, std::ptr::null_mut()) != 0 {
                    let s = String::from_utf16_lossy(&buf[..(blen as usize / 2)]);
                    retry_after = s.trim().parse().ok();
                }
            }
            let mut body = Vec::new();
            loop {
                let mut avail: u32 = 0;
                if WinHttpQueryDataAvailable(req.0, &mut avail) == 0 {
                    return Err(last_error("read"));
                }
                if avail == 0 {
                    break;
                }
                let start = body.len();
                body.resize(start + avail as usize, 0);
                let mut read: u32 = 0;
                if WinHttpReadData(req.0, body[start..].as_mut_ptr() as *mut c_void, avail, &mut read) == 0 {
                    return Err(last_error("read"));
                }
                body.truncate(start + read as usize);
                if body.len() > 8 * 1024 * 1024 {
                    bail!("response too large");
                }
            }
            Ok(Response { status: status as u16, body, retry_after })
        }
    }

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};

    pub fn protect(data: &[u8]) -> Result<Vec<u8>> {
        unsafe {
            let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
            let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
            if CryptProtectData(&input, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) == 0 {
                return Err(last_error("CryptProtectData"));
            }
            let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(out.pbData as *mut c_void);
            Ok(v)
        }
    }
    pub fn unprotect(data: &[u8]) -> Result<Vec<u8>> {
        unsafe {
            let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
            let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
            if CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) == 0 {
                return Err(last_error("CryptUnprotectData"));
            }
            let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(out.pbData as *mut c_void);
            Ok(v)
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn get(_url: &str, _headers: &[(&str, &str)], _timeout_ms: i32) -> Result<Response> {
        bail!("network lookups are only available on Windows")
    }
    pub fn protect(_data: &[u8]) -> Result<Vec<u8>> {
        bail!("key storage is only available on Windows")
    }
    pub fn unprotect(_data: &[u8]) -> Result<Vec<u8>> {
        bail!("key storage is only available on Windows")
    }
}

/// HTTPS GET with extra request headers.
pub fn get(url: &str, headers: &[(&str, &str)], timeout_ms: i32) -> Result<Response> {
    imp::get(url, headers, timeout_ms)
}
/// Encrypt for the current Windows account (DPAPI).
pub fn protect(data: &[u8]) -> Result<Vec<u8>> {
    imp::protect(data)
}
/// Decrypt what `protect` wrote (same Windows account only).
pub fn unprotect(data: &[u8]) -> Result<Vec<u8>> {
    imp::unprotect(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn urls() {
        let u = parse_url("https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4").unwrap();
        assert!(u.secure && u.host == "www.virustotal.com" && u.port == 443 && u.path == "/api/v3/ip_addresses/1.2.3.4");
        let u = parse_url("http://127.0.0.1:9911/api/v2/check?ipAddress=1.2.3.4").unwrap();
        assert!(!u.secure && u.host == "127.0.0.1" && u.port == 9911 && u.path == "/api/v2/check?ipAddress=1.2.3.4");
    }
    #[cfg(windows)]
    #[test]
    fn dpapi_round_trip() {
        let c = protect(b"secret-key-123").unwrap();
        assert_ne!(&c[..], b"secret-key-123");
        assert_eq!(unprotect(&c).unwrap(), b"secret-key-123");
    }
}
