#![forbid(unsafe_code)]
pub mod updates;
pub mod feeds;
pub mod livefeeds;
pub mod intel;
pub mod store;
pub mod updater;
#[cfg(feature = "yara")]
pub mod yara;
pub mod hashscan;
pub mod clamav;
pub mod composite;
use std::{fs, io::Read, path::{Path, PathBuf}};
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict { Clean, Detected(String), Unavailable, Error(String) }
pub trait ScanProvider { fn scan(&self, data: &[u8]) -> Verdict; }
pub struct Unconfigured;
impl ScanProvider for Unconfigured {
    fn scan(&self, _: &[u8]) -> Verdict { Verdict::Unavailable }
}
#[derive(Clone, Copy)]
pub struct Limits { pub max_bytes: usize, pub max_entries: usize, pub max_depth: usize }
impl Default for Limits {
    fn default() -> Self { Self { max_bytes: 32 * 1024 * 1024, max_entries: 10000, max_depth: 32 } }
}
fn is_link(m: &fs::Metadata) -> bool {
    #[cfg(windows)] {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 { return true; }
    }
    m.file_type().is_symlink()
}
pub fn scan_file(provider: &dyn ScanProvider, path: &Path) -> Verdict {
    scan_bounded(provider, path, Limits::default())
}
fn scan_bounded(provider: &dyn ScanProvider, path: &Path, limits: Limits) -> Verdict {
    let result = (|| -> std::io::Result<Vec<u8>> {
        let m = fs::symlink_metadata(path)?;
        if is_link(&m) || !m.is_file() || m.len() > limits.max_bytes as u64 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "Unsupported file or size limit"));
        }
        let f = fs::File::open(path)?;
        if !f.metadata()?.is_file() { return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "Not a regular file")); }
        let mut data = Vec::new();
        f.take((limits.max_bytes as u64).saturating_add(1)).read_to_end(&mut data)?;
        if data.len() > limits.max_bytes { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Size limit exceeded")); }
        Ok(data)
    })();
    match result { Ok(data) => provider.scan(&data), Err(e) => Verdict::Error(e.to_string()) }
}
#[derive(Default, Debug)]
pub struct Summary { pub clean: usize, pub detected: usize, pub unavailable: usize, pub errors: usize, pub truncated: bool }
impl Summary {
    pub fn exit_code(&self) -> u8 {
        if self.detected > 0 { 1 } else if self.truncated || self.errors > 0 || self.unavailable > 0 || self.clean == 0 { 2 } else { 0 }
    }
    fn record(&mut self, v: &Verdict) {
        match v { Verdict::Clean => self.clean += 1, Verdict::Detected(_) => self.detected += 1, Verdict::Unavailable => self.unavailable += 1, Verdict::Error(_) => self.errors += 1 }
    }
}
pub fn scan_tree(provider: &dyn ScanProvider, root: &Path, limits: Limits, mut report: impl FnMut(&Path, &Verdict)) -> Summary {
    let mut summary = Summary::default();
    let mut pending = vec![(PathBuf::from(root), 0usize)];
    let mut visited = 0usize;
    while let Some((path, depth)) = pending.pop() {
        if visited >= limits.max_entries { summary.truncated = true; break; }
        visited += 1;
        let verdict = match fs::symlink_metadata(&path) {
            Ok(m) if !is_link(&m) && m.is_dir() => {
                if depth >= limits.max_depth { summary.truncated = true; continue; }
                match fs::read_dir(&path) {
                    Ok(entries) => {
                        for entry in entries {
                            if pending.len() >= limits.max_entries.saturating_sub(visited) { summary.truncated = true; break; }
                            match entry {
                                Ok(e) => pending.push((e.path(), depth + 1)),
                                Err(e) => { let v = Verdict::Error(e.to_string()); summary.record(&v); report(&path, &v); }
                            }
                        }
                        continue;
                    }
                    Err(e) => Verdict::Error(e.to_string()),
                }
            }
            Ok(_) => scan_bounded(provider, &path, limits),
            Err(e) => Verdict::Error(e.to_string()),
        };
        summary.record(&verdict);
        report(&path, &verdict);
    }
    summary
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn unavailable_is_not_clean() { assert_eq!(Unconfigured.scan(b"sample"), Verdict::Unavailable); }
    #[test] fn directory_is_rejected() { assert!(matches!(scan_file(&Unconfigured, Path::new(".")), Verdict::Error(_))); }
    #[test] fn real_file_unavailable() { assert_eq!(scan_file(&Unconfigured, Path::new("Cargo.toml")), Verdict::Unavailable); }
    #[test] fn size_limit() { assert!(matches!(scan_bounded(&Unconfigured, Path::new("Cargo.toml"), Limits { max_bytes: 0, ..Limits::default() }), Verdict::Error(_))); }
    #[test] fn zero_budget() { let s = scan_tree(&Unconfigured, Path::new("."), Limits { max_entries: 0, ..Limits::default() }, |_, _| {}); assert!(s.truncated); assert_eq!(s.exit_code(), 2); }
    #[test] fn tree_reports_unavailable() { let s = scan_tree(&Unconfigured, Path::new("src"), Limits::default(), |_, _| {}); assert!(s.unavailable >= 2); assert_eq!(s.exit_code(), 2); }
}
