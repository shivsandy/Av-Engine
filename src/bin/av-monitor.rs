#![forbid(unsafe_code)]
use av_engine::{clamav::ClamAv, scan_file};
use notify::{Event, EventKind, RecursiveMode, Watcher};
use std::{error::Error, path::Path, sync::{atomic::{AtomicBool, Ordering}, mpsc::sync_channel, Arc}};
fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let root = args.next().ok_or("Usage: av-monitor <directory>")?;
    if args.next().is_some() { return Err("Expected one directory".into()); }
    let root = std::fs::canonicalize(root)?;
    if !root.is_dir() { return Err("Expected directory".into()); }
    let (tx, rx) = sync_channel::<notify::Result<Event>>(1024);
    let lost = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&lost);
    let mut watcher = notify::recommended_watcher(move |event| {
        if tx.try_send(event).is_err() { flag.store(true, Ordering::Relaxed); }
    })?;
    watcher.watch(Path::new(&root), RecursiveMode::Recursive)?;
    eprintln!("Monitoring {:?}; advisory only, not execution blocking", root);
    loop {
        if lost.swap(false, Ordering::Relaxed) { eprintln!("WARNING: monitoring events lost; manual rescan required"); }
        match rx.recv_timeout(std::time::Duration::from_secs(1)) {
            Ok(Ok(event)) => {
                if event.need_rescan() { eprintln!("WARNING: filesystem rescan required"); }
                if matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                    for path in event.paths {
                        if path.starts_with(&root) && std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                            println!("{:?}: {:?}", path, scan_file(&ClamAv, &path));
                        }
                    }
                }
            }
            Ok(Err(e)) => eprintln!("WARNING: watcher error: {e}"),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {},
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Err("Watcher disconnected".into()),
        }
    }
}
