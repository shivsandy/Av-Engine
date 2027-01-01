#![forbid(unsafe_code)]
use av_engine::{scan_tree, Limits, Unconfigured};
fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(path) = args.next() else {
        eprintln!("Usage: av-engine <file-or-directory>");
        return std::process::ExitCode::from(2);
    };
    if args.next().is_some() { eprintln!("Expected one path"); return std::process::ExitCode::from(2); }
    eprintln!("Bitdefender provider not configured; no malware detection is active.");
    let summary = scan_tree(&Unconfigured, std::path::Path::new(&path), Limits::default(), |p, v| println!("{:?}: {:?}", p, v));
    println!("{:?}", summary);
    std::process::ExitCode::from(summary.exit_code())
}
