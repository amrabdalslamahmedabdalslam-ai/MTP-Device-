# AMR Mobile Unlocker — Architecture

Workstation tablet (SM-T509 / Termux + BakaSU) operating on customer
Android devices via USB-C OTG. Workshop tool: diagnose, backup, verify,
restore — without losing customer data.

## Core

- RootBridge → su -c wrapper (BakaSU)
- SafetyGate → ALLOW / DENY / CONSENT_REQUIRED
- AuditLog → JSON Lines
- AdbModule + MtpModule → read-only + consent-gated pulls
- Crypto → AES-256-GCM, PBKDF2 (600k), SHA-256
- BackupEngine → backup / verify / restore
- tools/amr.cpp → unified CLI
