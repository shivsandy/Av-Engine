use crate::{ScanProvider, Verdict};
pub struct Yara { rules: yara_x::Rules }
impl Yara {
    pub fn compile(source: &str) -> Result<Self, String> {
        yara_x::compile(source).map(|rules| Self { rules }).map_err(|e| e.to_string())
    }
}
impl ScanProvider for Yara {
    fn scan(&self, data: &[u8]) -> Verdict {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.set_timeout(std::time::Duration::from_secs(5));
        match scanner.scan(data) {
            Ok(result) => match result.matching_rules().next() {
                Some(rule) => Verdict::Detected(format!("YARA-X: {}", rule.identifier())),
                None => Verdict::Clean,
            },
            Err(e) => Verdict::Error(e.to_string()),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn harmless_rule() {
        let yara = Yara::compile("rule fixture { strings: $a = \"AV_TEST_MARKER\" condition: $a }").unwrap();
        assert!(matches!(yara.scan(b"AV_TEST_MARKER"), Verdict::Detected(_)));
        assert_eq!(yara.scan(b"ordinary text"), Verdict::Clean);
    }
}
