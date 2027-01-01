# Architecture

Generic ScanProvider accepts bounded byte snapshots. ClamAV uses local clamd INSTREAM over loopback TCP. Composite aggregates providers conservatively: detection wins, otherwise incomplete or error prevents a clean verdict. Only ClamAV is wired into CLI today. YARA and other feeds are planned. No paid service is configured.

Trust boundary: clamd TCP is unauthenticated; use a trusted local daemon only. Per-I/O timeouts are not total deadlines. Filesystem path checks remain race-prone. Freshness, update authenticity and rollback policy must be integrated in phase 2. No automatic quarantine, kernel driver or real-time monitoring yet. Keep Defender enabled.
