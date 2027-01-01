//! Local clamd integration; no remote endpoints or automatic daemon installation.
use crate::{ScanProvider, Verdict};
use std::{io::{Read, Write}, net::{SocketAddr, TcpStream}, time::Duration};
pub struct ClamAv;
impl ScanProvider for ClamAv {
    fn scan(&self, data: &[u8]) -> Verdict {
        match exchange(data) {
            Ok(reply) => parse(&reply),
            Err(e) => Verdict::Error(format!("ClamAV: {e}")),
        }
    }
}
fn exchange(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let addr = SocketAddr::from(([127,0,0,1],3310));
    let timeout = Duration::from_secs(5);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(b"zINSTREAM\0")?;
    for chunk in data.chunks(65536) {
        stream.write_all(&(chunk.len() as u32).to_be_bytes())?;
        stream.write_all(chunk)?;
    }
    stream.write_all(&0u32.to_be_bytes())?;
    let mut reply = Vec::new();
    let mut buf = [0u8; 512];
    while reply.len() < 4096 {
        let n = stream.read(&mut buf)?;
        if n == 0 { break; }
        reply.extend_from_slice(&buf[..n]);
        if reply.contains(&0) { break; }
    }
    Ok(reply)
}
fn parse(reply: &[u8]) -> Verdict {
    let Ok(s) = std::str::from_utf8(reply) else { return Verdict::Error("Invalid ClamAV response".into()); };
    let Some(s) = s.strip_suffix('\0') else { return Verdict::Error("Incomplete ClamAV response".into()); };
    if s == "stream: OK" { return Verdict::Clean; }
    if let Some(name) = s.strip_prefix("stream: ").and_then(|s| s.strip_suffix(" FOUND")) {
        if !name.is_empty() && !name.chars().any(char::is_control) { return Verdict::Detected(format!("ClamAV: {name}")); }
    }
    Verdict::Error("Unexpected ClamAV response".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn clean() { assert_eq!(parse(b"stream: OK\0"), Verdict::Clean); }
    #[test] fn found() { assert!(matches!(parse(b"stream: Eicar-Test-Signature FOUND\0"), Verdict::Detected(_))); }
    #[test] fn incomplete() { assert!(matches!(parse(b"stream: OK"), Verdict::Error(_))); }
    #[test] fn error() { assert!(matches!(parse(b"INSTREAM size limit exceeded. ERROR\0"), Verdict::Error(_))); }
}
