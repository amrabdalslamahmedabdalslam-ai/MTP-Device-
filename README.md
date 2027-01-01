# MTP-Device-

Building a device password recovery application without losing customer data

## Status

- [x] Phase 0 — Host environment verification (SM-T509 / Termux / BakaSU)
- [x] Phase 1 — Core infrastructure (RootBridge, SafetyGate, AuditLog)
- [ ] Phase 2 — USB enumeration + Boot mode detection  ← current
- [ ] Phase 3 — ADB module (read-only)
- [ ] Phase 4 — Fastboot module
- [ ] Phase 5 — MTP module
- [ ] Phase 6 — Backup engine
- [ ] Phase 7 — Samsung Download
- [ ] Phase 8 — Qualcomm EDL
- [ ] Phase 9 — MediaTek BROM
- [ ] Phase 10 — Unisoc FDL

## Build

cmake -S . -B build
cmake --build build
cd build && ctest --output-on-failure

## Safety

Hard denylist + consent-required + allowlist in include/amr/safety_gate.hpp.
Customer context (customer_id, target_serial) is mandatory for any
operation on customer devices.
