#![forbid(unsafe_code)]
use av_engine::{scan_tree, Limits, clamav::ClamAv, intel::Indicators, hashscan::HashScanner, ScanProvider, Verdict};
use std::{fs::File, io::BufReader};
struct Combined<'a>(HashScanner<'a>);
impl ScanProvider for Combined<'_> {
    fn scan(&self, data: &[u8]) -> Verdict {
        match self.0.scan(data) {
            v @ Verdict::Detected(_) => v,
            _ => ClamAv.scan(data),
        }
    }
}
fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(path) = args.next() else {
        eprintln!("Usage: av-engine <file-or-directory> [trusted-indicators.tsv]");
        return std::process::ExitCode::from(2);
    };
    let snapshot = args.next();
    if args.next().is_some() { return std::process::ExitCode::from(2); }
    let mut db = Indicators::default();
    if let Some(snapshot) = snapshot {
        if let Err(e) = File::open(snapshot).and_then(|f| db.replace(1, BufReader::new(f))) {
            eprintln!("Indicator import failed: {e}");
            return std::process::ExitCode::from(2);
        }
        eprintln!("Using caller-trusted local indicators; authenticity and freshness not verified.");
    }
    eprintln!("Using local ClamAV; database freshness not verified.");
    let scanner = Combined(HashScanner(&db));
    let summary = scan_tree(&scanner, std::path::Path::new(&path), Limits::default(), |p, v| println!("{:?}: {:?}", p, v));
    println!("{:?}", summary);
    std::process::ExitCode::from(summary.exit_code())
}
