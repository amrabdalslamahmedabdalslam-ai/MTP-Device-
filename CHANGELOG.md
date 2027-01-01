# Changelog

## Phase 6 (complete) — Backup & Restore
- Crypto: AES-256-GCM, PBKDF2 (600k), SHA-256 (OpenSSL)
- Consent: UUID v4 records with customer_id + serial + scope + expiry
- Backup: adb pull + streaming encrypt + manifest
- Verify: SHA encrypted + decrypt-and-verify-plaintext
- Restore: local decrypt + SHA verify
- Unified CLI: `amr` (detect/diag/mtp/consent/backup/verify/restore)
- Termux:Widget shortcuts in `~/.shortcuts/`

## Phase 5A — MTP read-only
- libmtp integration, detect/folders/files summary

## Phases 0-3 — Infrastructure
- RootBridge (su -c), SafetyGate, AuditLog, UsbEnumerator,
  BootModeDetector, AdbModule (read-only + pull/push)

## Tests
- 11 tests, 4 skipped when A05s disconnected (SKIP_RETURN_CODE 77)
