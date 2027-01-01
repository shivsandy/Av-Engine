# Architecture

The Rust core exposes explicit scan verdicts. The only planned signature backend is an authorized Bitdefender SDK. Its updater must verify vendor authenticity, enforce rollback protection, and retain the last verified database. Missing or expired definitions must be reported as degraded protection. No unofficial endpoints or proprietary database extraction.

Future Windows monitoring, quarantine and UI are separate modules. Use least privilege, authenticated local IPC, explicit quarantine consent and reversible recovery. Never disable Defender. Test using harmless fixtures and isolated authorized labs. No kernel driver is currently implemented.
