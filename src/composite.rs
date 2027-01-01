use crate::{ScanProvider, Verdict};
pub struct Composite<'a> { pub providers: Vec<&'a dyn ScanProvider> }
impl ScanProvider for Composite<'_> {
    fn scan(&self, data: &[u8]) -> Verdict {
        if self.providers.is_empty() { return Verdict::Unavailable; }
        let mut incomplete = false;
        let mut error = None;
        for provider in &self.providers {
            match provider.scan(data) {
                Verdict::Detected(name) => return Verdict::Detected(name),
                Verdict::Unavailable => incomplete = true,
                Verdict::Error(e) => error = Some(e),
                Verdict::Clean => {}
            }
        }
        if let Some(e) = error { Verdict::Error(e) } else if incomplete { Verdict::Unavailable } else { Verdict::Clean }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Unconfigured;
    struct Clean;
    impl ScanProvider for Clean { fn scan(&self, _: &[u8]) -> Verdict { Verdict::Clean } }
    struct Found;
    impl ScanProvider for Found { fn scan(&self, _: &[u8]) -> Verdict { Verdict::Detected("fixture".into()) } }
    #[test] fn empty() { assert_eq!(Composite { providers: vec![] }.scan(b""), Verdict::Unavailable); }
    #[test] fn incomplete() { assert_eq!(Composite { providers: vec![&Clean, &Unconfigured] }.scan(b""), Verdict::Unavailable); }
    #[test] fn detection_wins() { assert!(matches!(Composite { providers: vec![&Unconfigured, &Found] }.scan(b""), Verdict::Detected(_))); }
    #[test] fn all_clean() { assert_eq!(Composite { providers: vec![&Clean, &Clean] }.scan(b""), Verdict::Clean); }
}
