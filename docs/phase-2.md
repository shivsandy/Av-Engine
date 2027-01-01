# Phase 2: Bitdefender only

Official OEM SDK: https://www.bitdefender.com/en-us/oem/endpoint-protection

The high-level anti-malware SDK is the intended integration for byte-buffer scans. Obtain authorized SDK binaries, documentation, license and update entitlement before writing the actual adapter. Do not commit credentials or vendor binaries. No unofficial URLs, database extraction or alternate signature feeds.

Implemented: in-memory update scheduling policy, initial due check, one-hour check interval, exponential retry from 60 seconds capped at one hour, 24-hour freshness threshold, explicit unconfigured/unknown/fresh/stale status. These are provisional application defaults, not vendor requirements. Four unit tests cover policy behavior.

Not implemented: actual SDK calls, automatic background service, network downloads, cryptographic verification, persistent state, rollback prevention, atomic activation or scan gating. The policy trusts its caller to report verified status; it is not a trust boundary. Use monotonic elapsed time from a common origin. On restart status is unknown. Existing scanner remains unconfigured and cannot return clean. Vendor SDK must authenticate updates and enforce rollback policy before reporting success. Never mark a failed update as verified.

Acceptance: obtain SDK and confirm license; implement documented adapter; validate authentic updates and rejection of tampered/older updates; verify offline behavior, concurrency, restart recovery and actual detection with harmless vendor-approved test fixtures; run Windows CI. Until then phase 2 is partial and not production protection.
