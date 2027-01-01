#![forbid(unsafe_code)]
use std::path::Path;
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict { Clean, Detected(String), Unavailable, Error(String) }
pub trait BitdefenderProvider { fn scan(&self, path: &Path) -> Verdict; }
pub struct Unconfigured;
impl BitdefenderProvider for Unconfigured {
    fn scan(&self, _: &Path) -> Verdict { Verdict::Unavailable }
}
pub fn scan_file(provider: &dyn BitdefenderProvider, path: &Path) -> Verdict {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => provider.scan(path),
        Ok(_) => Verdict::Error("Not a regular file".into()),
        Err(e) => Verdict::Error(e.to_string()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn unavailable_is_not_clean() {
        assert_eq!(Unconfigured.scan(Path::new("sample")), Verdict::Unavailable);
    }
    #[test] fn directory_is_rejected() {
        assert!(matches!(scan_file(&Unconfigured, Path::new(".")), Verdict::Error(_)));
    }
}
