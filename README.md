# AV Engine

Experimental Windows-first Rust antivirus. Keep Microsoft Defender enabled. Not production protection.

## Open-source scanning
Install ClamAV from https://www.clamav.net/downloads, configure FreshClam and update definitions, then configure clamd to listen only on 127.0.0.1:3310. Never expose clamd to a network; its TCP protocol is unauthenticated. Start clamd separately. Run `cargo test` and `cargo run -- <file-or-directory>`. The CLI sends bounded file contents to the local daemon. Clean means no detection by the configured engine, not proof of safety. Database freshness and daemon identity are not verified by this prototype. No automatic installation or signature download is implemented here.

## Roadmap
1. Modular core and ClamAV adapter
2. Multi-source signatures, verified updates, YARA and hash feeds
3. Real-time monitoring
4. Web and phishing protection
5. Behavioral and ML detection
6. Ransomware and network protection
7. UI and quarantine
8. Independent validation

Review each feed's terms before use. No proprietary SDK required. Historical phase-2 documentation describes the superseded Bitdefender-only plan.
