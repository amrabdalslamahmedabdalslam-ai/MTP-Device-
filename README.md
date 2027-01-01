# MTP-Device-

Workshop tool for Android device recovery without losing customer data.
Runs on Samsung Galaxy Tab A7 (SM-T509) with Termux + BakaSU root.

## Build

    cmake -S . -B build && cmake --build build
    cd build && ctest --output-on-failure

## CLI (tools/amr.cpp)

    amr detect [--verbose]
    amr diag <customer_id> <serial>
    amr mtp <serial> [--folders] [--files]
    amr consent create|show|list|revoke
    amr backup <consent_id> <password> <remote1> ...
    amr verify <backup_dir> [password]
    amr restore <backup_dir> <password> <target_dir>

## Widgets

    ~/.shortcuts/01-backup.sh
    ~/.shortcuts/02-diag.sh
    ~/.shortcuts/03-verify.sh

## Safety

DENY is never bypassed by consent. Every operation logged (JSON Lines).
See ARCHITECTURE.md and CHANGELOG.md.
