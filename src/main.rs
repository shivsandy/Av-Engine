#![forbid(unsafe_code)]
use av_engine::{scan_tree, Limits, clamav::ClamAv};
fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(path) = args.next() else {
        eprintln!("Usage: av-engine <file-or-directory>");
        return std::process::ExitCode::from(2);
    };
    if args.next().is_some() { eprintln!("Expected one path"); return std::process::ExitCode::from(2); }
    eprintln!("Using local ClamAV daemon on 127.0.0.1:3310; database freshness is not yet verified.");
    let summary = scan_tree(&ClamAv, std::path::Path::new(&path), Limits::default(), |p, v| println!("{:?}: {:?}", p, v));
    println!("{:?}", summary);
    std::process::ExitCode::from(summary.exit_code())
}
