# AV Engine

Experimental Windows-first antivirus engine written in Rust. Not production protection; keep Microsoft Defender enabled.

## Signature policy
Bitdefender is the exclusive intended signature provider. An authorized SDK and license are required. No proprietary signatures are bundled or downloaded, and no alternate signature provider is enabled. Until integration is available, scans report unavailable rather than clean.

## Roadmap
1. Core scanning and explicit verdicts
2. Authorized Bitdefender SDK integration and verified updates
3. Real-time file monitoring
4. Behavioral detection
5. Local ML evaluation
6. Ransomware and network protection
7. Desktop UI and quarantine
8. Independent testing and release hardening

## Development
Run `cargo test` and `cargo run -- <file>` after installing Rust. Initial scaffold is not a malware detector.
