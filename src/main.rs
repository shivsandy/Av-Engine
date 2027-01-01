#![forbid(unsafe_code)]
use av_engine::{scan_file, Unconfigured, Verdict};
fn main() -> std::process::ExitCode {
    let Some(path) = std::env::args_os().nth(1) else {
        eprintln!("Usage: av-engine <file>");
        return std::process::ExitCode::from(2);
    };
    let verdict = scan_file(&Unconfigured, std::path::Path::new(&path));
    println!("{:?}", verdict);
    std::process::ExitCode::from(match verdict { Verdict::Clean => 0, Verdict::Detected(_) => 1, _ => 2 })
}
