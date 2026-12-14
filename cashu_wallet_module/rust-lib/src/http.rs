//! How the wallet reaches a mint. Through Tor (tor_module, in the module) by default; a
//! direct connection only to a mint on this computer or the local network, and only when the
//! user chose it for that mint.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// One HTTP exchange. `isolation` groups requests that may share a Tor circuit: the wallet
/// uses one per operation, so the mint can't link two operations by their circuit.
/// The most a mint may answer (keysets of many units included); anything larger is refused
/// before it is held in memory.
pub const MAX_RESPONSE: usize = 8 << 20;

pub trait Http: Send + Sync {
    fn send(&self, method: &str, url: &str, body: Option<&[u8]>, isolation: &str) -> Result<(u16, Vec<u8>), String>;
}

/// Split `http://host:port/path` into its parts. Only plain http: a direct mint is local.
pub fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url.strip_prefix("http://").ok_or("a direct connection is plain http to a local mint")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
        let end = h.find(']').ok_or("bad IPv6 host")?;
        let port = h[end + 1..].strip_prefix(':').map(|p| p.parse::<u16>()).transpose().map_err(|_| "bad port")?;
        (h[..end].to_string(), port.unwrap_or(80))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "bad port")?),
            None => (hostport.to_string(), 80),
        }
    };
    Ok((host, port, path.to_string()))
}

/// Loopback, private (RFC 1918 / ULA), link-local or CGNAT: never the open internet.
pub fn is_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local() || (v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64),
        IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// A minimal HTTP/1.1 client for a mint on this computer or the local network. Refuses any
/// address that resolves outside it, so a direct mint can't become a way around Tor.
pub struct Direct {
    pub timeout: Duration,
}

impl Default for Direct {
    fn default() -> Self {
        Direct { timeout: Duration::from_secs(30) }
    }
}

impl Http for Direct {
    fn send(&self, method: &str, url: &str, body: Option<&[u8]>, _isolation: &str) -> Result<(u16, Vec<u8>), String> {
        let (host, port, path) = parse_http_url(url)?;
        let addr = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| format!("{host}: {e}"))?
            .find(|a| is_local(&a.ip()))
            .ok_or_else(|| format!("{host} is not on this computer or the local network; use Tor"))?;
        let mut s = TcpStream::connect_timeout(&addr, self.timeout).map_err(|e| format!("{url}: {e}"))?;
        s.set_read_timeout(Some(self.timeout)).ok();
        s.set_write_timeout(Some(self.timeout)).ok();
        let body = body.unwrap_or_default();
        let host_header = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        s.write_all(head.as_bytes()).and_then(|_| s.write_all(body)).map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        // Header room on top of the body cap; one byte more means too large.
        let cap = (MAX_RESPONSE + (64 << 10)) as u64;
        (&mut s).take(cap + 1).read_to_end(&mut raw).map_err(|e| e.to_string())?;
        if raw.len() as u64 > cap {
            return Err(format!("{url}: the answer is too large"));
        }
        parse_response(&raw)
    }
}

/// Status and body of a whole HTTP/1.1 response (content-length, chunked or read-to-close).
pub fn parse_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no HTTP header")?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| "bad header")?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or("bad status line")?;
    let mut chunked = false;
    let mut len = None;
    for l in lines {
        let (k, v) = l.split_once(':').unwrap_or((l, ""));
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        if k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked") {
            chunked = true;
        }
        if k == "content-length" {
            len = v.parse::<usize>().ok();
        }
    }
    let body = &raw[end + 4..];
    if chunked {
        let mut out = Vec::new();
        let mut rest = body;
        loop {
            let nl = rest.windows(2).position(|w| w == b"\r\n").ok_or("bad chunk")?;
            let size = usize::from_str_radix(std::str::from_utf8(&rest[..nl]).map_err(|_| "bad chunk")?.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| "bad chunk size")?;
            rest = &rest[nl + 2..];
            if size == 0 {
                break;
            }
            if rest.len() < size {
                return Err("short chunk".into());
            }
            if out.len() + size > MAX_RESPONSE {
                return Err("the answer is too large".into());
            }
            out.extend_from_slice(&rest[..size]);
            rest = &rest[(size + 2).min(rest.len())..];
        }
        return Ok((status, out));
    }
    let body = match len {
        Some(n) if n <= body.len() => &body[..n],
        _ => body,
    };
    if body.len() > MAX_RESPONSE {
        return Err("the answer is too large".into());
    }
    Ok((status, body.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(parse_http_url("http://127.0.0.1:3338/v1/info").unwrap(), ("127.0.0.1".into(), 3338, "/v1/info".into()));
        assert_eq!(parse_http_url("http://[::1]:80").unwrap(), ("::1".into(), 80, "/".into()));
        assert!(parse_http_url("https://mint.example").is_err());
    }

    #[test]
    fn only_local_addresses() {
        for ok in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "100.64.0.1", "::1", "fd00::1", "fe80::1"] {
            assert!(is_local(&ok.parse().unwrap()), "{ok}");
        }
        for no in ["8.8.8.8", "100.128.0.1", "2001:db8::1", "1.1.1.1"] {
            assert!(!is_local(&no.parse().unwrap()), "{no}");
        }
    }

    #[test]
    fn huge_answers_are_refused() {
        let mut big = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        big.resize(big.len() + MAX_RESPONSE + 1, b'x');
        assert!(parse_response(&big).unwrap_err().contains("too large"));
        let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..3 {
            chunked.extend_from_slice(format!("{:x}\r\n", 3 << 20).as_bytes());
            chunked.resize(chunked.len() + (3 << 20), b'x');
            chunked.extend_from_slice(b"\r\n");
        }
        chunked.extend_from_slice(b"0\r\n\r\n");
        assert!(parse_response(&chunked).unwrap_err().contains("too large"));
    }

    #[test]
    fn responses() {
        let (s, b) = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi").unwrap();
        assert_eq!((s, b.as_slice()), (200, &b"hi"[..]));
        let (s, b) = parse_response(b"HTTP/1.1 400 X\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap();
        assert_eq!((s, b.as_slice()), (400, &b"abcde"[..]));
    }
}
