use crate::{intel::Indicators, ScanProvider, Verdict};
use sha2::{Digest, Sha256};
pub struct HashScanner<'a>(pub &'a Indicators);
impl ScanProvider for HashScanner<'_> {
    fn scan(&self, data: &[u8]) -> Verdict {
        let digest = format!("{:x}", Sha256::digest(data));
        if self.0.has_hash(&digest) { Verdict::Detected("Local SHA-256 indicator match".into()) }
        else { Verdict::Unavailable }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn known_hash() {
        let mut db = Indicators::default();
        db.replace(1, &b"sha256\tba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"[..]).unwrap();
        assert!(matches!(HashScanner(&db).scan(b"abc"), Verdict::Detected(_)));
        assert_eq!(HashScanner(&db).scan(b"other"), Verdict::Unavailable);
    }
}
