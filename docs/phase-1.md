# Phase 1

Audit: initial scanner accepted only one path and passed a mutable filesystem path to the provider. No recursive scan or resource limits existed.

Implementation: bounded byte snapshots, iterative traversal, file and directory scanning, explicit summary and exit codes, six unit tests. Defaults: 32 MiB per file, 10,000 entries, depth 32. Symlinks and Windows reparse points are rejected when observed. No files are modified.

Run `cargo test` and `cargo run -- <path>`. Exit 0 means all reported files clean and no incomplete results; 1 means detection; 2 means incomplete or unavailable. The unconfigured provider never returns clean.

Limitations: no authorized Bitdefender SDK yet; no actual malware detection. Path metadata checks are not race-proof and parent path components may traverse links. Do not scan adversarially changing trees with elevated privileges. No archive expansion, timeout enforcement, or real-time protection. Memory limits are per file, not total process RSS. CI is configured but results must be checked before claiming validation. No performance benchmark performed.
