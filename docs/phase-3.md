# Phase 3: user-mode monitoring

Run `cargo run --bin av-monitor -- <directory>` with local ClamAV configured. Recursive filesystem create/modify notifications trigger bounded scans. Queue capacity is 1024 events; overflow is reported, not silently treated as protection. This is advisory monitoring, not pre-execution blocking. No initial scan, debounce, automatic rescan, process monitoring, ETW, Windows service, quarantine, or kernel driver is implemented. Filesystem races remain possible. Keep Defender enabled. CI and live Windows event tests are required before release.
