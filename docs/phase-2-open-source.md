# Phase 2A/B — open-source revision

15 sources registered in src/feeds.rs; only ClamAV scanning adapter is connected. Catalog entries are not download adapters. Review licenses, credentials, API limits and supported formats before enabling each source. No remote feed downloads are implemented.

The local indicator module accepts trusted normalized TSV snapshots (sha256, url, ip), exact matching only. It validates size and format, deduplicates, rejects non-increasing caller-supplied generations, and preserves the previous in-memory snapshot on failure. It does not authenticate input, calculate file hashes, normalize URLs, match CIDRs, persist data or integrate with the CLI. No claim of cryptographic rollback protection.

Existing update policy provides hourly checks and bounded retry calculations, not a running scheduler. ClamAV FreshClam must be configured separately using official instructions. No automatic background updates are active. YARA, Sigma, network rules and all other source-specific adapters remain pending.

Tests use synthetic indicators only. CI and live integration must be verified. Phase 2 is partial. Historical Bitdefender-only plan is superseded.
