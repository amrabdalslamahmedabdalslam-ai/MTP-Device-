#include <amr/root_bridge.hpp>
#include <amr/usb_enumerate.hpp>
#include <amr/boot_mode_detect.hpp>
#include <amr/adb_module.hpp>
#include <amr/mtp_module.hpp>
#include <amr/safety_gate.hpp>
#include <amr/audit_log.hpp>
#include <amr/consent.hpp>
#include <amr/backup_engine.hpp>

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

static std::string sessions_root() {
    const char* home = std::getenv("HOME");
    if (home && home[0]) return std::string(home) + "/amr-sessions";
    return "./amr-sessions";
}

static std::string audit_path() {
    const char* tmp = std::getenv("TMPDIR");
    std::string base = (tmp && tmp[0]) ? std::string(tmp) : std::string(".");
    return base + "/amr_audit.log";
}

static void usage(const char* argv0) {
    std::cerr <<
        "Usage: " << argv0 << " <command> [args]\n\n"
        "Commands:\n"
        "  detect [--verbose]                 USB enumerate + boot mode (Phase 2)\n"
        "  diag <customer_id> <serial>        ADB read-only getprop (Phase 3)\n"
        "  mtp <serial> [--folders] [--files] [--max-files N]\n"
        "                                     MTP read-only (Phase 5A)\n"
        "  consent create <customer_id> <serial> <hours> <scope1> [scope2...]\n"
        "  consent show <consent_id>\n"
        "  consent list\n"
        "  consent revoke <consent_id> <reason>\n"
        "  backup <consent_id> <password> <remote1> [remote2...] [--max-bytes N]\n"
        "  verify <backup_dir> [password]\n"
        "  restore <backup_dir> <password> <target_dir>\n";
}

static void cmd_detect(int argc, char** argv) {
    bool verbose = false;
    for (int i = 2; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--verbose" || a == "-v") verbose = true;
    }

    amr::RootBridge rb;
    amr::UsbEnumerator ue(&rb);
    amr::BootModeDetector det;

    auto devices = ue.enumerate();
    std::cout << "Found " << devices.size() << " USB device(s):\n\n";

    int shown = 0;
    for (const auto& d : devices) {
        if (d.is_root_hub && !verbose) continue;
        shown++;
        std::cout << "Path:         " << d.sysfs_path << "\n"
                  << "VID:PID:      "
                  << amr::UsbEnumerator::vid_pid_hex(d.vid, d.pid) << "\n"
                  << "Bus:Dev:      " << d.busnum << ":" << d.devnum << "\n"
                  << "Product:      " << d.product << "\n"
                  << "Manufacturer: " << d.manufacturer << "\n"
                  << "Serial:       " << d.serial << "\n"
                  << "Root Hub:     " << (d.is_root_hub ? "yes" : "no") << "\n";
        auto mode = det.detect(d);
        std::cout << "Detected:     " << amr::boot_mode_name(mode.mode)
                  << " (confidence=" << mode.confidence << ")\n"
                  << "Evidence:     " << mode.evidence << "\n"
                  << "---\n";
    }
    if (shown == 0) {
        std::cout << "No non-hub USB devices. Use --verbose to show root hubs.\n";
    }
}

static void cmd_diag(int argc, char** argv) {
    if (argc < 4) {
        std::cerr << "Usage: diag <customer_id> <serial>\n";
        return;
    }
    std::string customer_id = argv[2];
    std::string target_serial = argv[3];

    amr::RootBridge rb;
    amr::SafetyGate sg;
    amr::AuditLog audit(audit_path());
    amr::AdbModule adb(&rb, &sg, &audit);

    sg.set_customer_context(customer_id, target_serial);

    std::cout << "=== AMR diag (Phase 3 read-only) ===\n"
              << "Customer: " << customer_id << "\n"
              << "Target:   " << target_serial << "\n"
              << "Audit:    " << audit_path() << "\n\n";

    if (!adb.ensure_server()) {
        std::cerr << "ERROR: adb server unavailable\n";
        return;
    }

    auto devs = adb.devices();
    std::cout << "Devices (" << devs.size() << "):\n";
    for (const auto& d : devs) {
        std::cout << "  " << d.serial << " " << d.state
                  << " model=" << d.model
                  << " device=" << d.device << "\n";
    }
    std::cout << "\n--- Read-Only Props ---\n";

    const char* props[] = {
        "ro.product.model",
        "ro.product.manufacturer",
        "ro.build.version.release",
        "ro.build.version.sdk",
        "ro.serialno",
        "ro.bootloader",
        "ro.product.device",
    };
    for (const char* key : props) {
        std::string v = adb.getprop(target_serial, key);
        std::cout << key << " = " << v << "\n";
    }
}

static void cmd_mtp(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "Usage: mtp <serial> [--folders] [--files] [--max-files N]\n";
        return;
    }
    std::string target_serial = argv[2];
    bool show_folders = false;
    bool show_files = false;
    size_t max_files = 50;

    for (int i = 3; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--folders" || a == "-f") show_folders = true;
        else if (a == "--files") show_files = true;
        else if (a == "--max-files" && i + 1 < argc) {
            max_files = static_cast<size_t>(std::atoi(argv[++i]));
        }
    }

    amr::RootBridge rb;
    amr::SafetyGate sg;
    amr::AuditLog audit(audit_path());
    amr::MtpModule mtp(&rb, &sg, &audit);

    std::cout << "=== AMR mtp (Phase 5A read-only) ===\n"
              << "Target: " << target_serial << "\n"
              << "Audit:  " << audit_path() << "\n\n";

    amr::MtpDevice dev;
    if (!mtp.detect(dev)) {
        std::cerr << "ERROR: no MTP device detected\n";
        return;
    }
    std::cout << "Detected:\n"
              << "  Vendor:  " << dev.vendor << "\n"
              << "  Product: " << dev.product << "\n"
              << "  VID:PID: " << dev.vid << ":" << dev.pid << "\n\n";

    if (show_folders || (argc == 3)) {
        auto folders = mtp.list_folders();
        int top_level = 0;
        for (const auto& f : folders) if (f.depth == 0) top_level++;
        std::cout << "Folders:\n"
                  << "  total:     " << folders.size() << "\n"
                  << "  top-level: " << top_level << "\n\n";
    }

    if (show_files || (argc == 3)) {
        auto summary = mtp.list_files_summary(3, max_files);
        std::cout << "Files summary (capped at " << max_files << "):\n"
                  << "  parsed_ok:   " << (summary.parsed_ok ? "yes" : "no") << "\n"
                  << "  total_files: " << summary.total_files << "\n"
                  << "  total_bytes: " << summary.total_bytes << "\n"
                  << "  capped:      " << (summary.capped ? "yes" : "no") << "\n"
                  << "  sample:      " << summary.sample.size() << "\n"
                  << "  MTP serial:  " << summary.mtp_serial << "\n";
    }
}

static void cmd_consent_create(int argc, char** argv) {
    if (argc < 7) {
        std::cerr << "Usage: consent create <customer_id> <serial> <hours> <scope1> [scope2...]\n";
        return;
    }
    std::string customer_id = argv[3];
    std::string serial = argv[4];
    int hours = std::atoi(argv[5]);
    if (hours <= 0) { std::cerr << "hours must be positive\n"; return; }

    amr::ConsentRecord rec;
    rec.customer_id = customer_id;
    rec.target_serial = serial;
    rec.operation = "backup";
    rec.expires_at = amr::ConsentManager::iso8601_add_hours(hours);
    for (int i = 6; i < argc; i++) rec.scope.push_back(argv[i]);
    rec.operator_name = "cli_user";
    rec.verbal_or_written = "written";

    amr::ConsentManager cm(sessions_root());
    std::string cid = cm.create_consent(rec);
    if (cid.empty()) { std::cerr << "Failed to create consent\n"; return; }

    std::cout << "consent_id: " << cid << "\n"
              << "expires_at: " << rec.expires_at << "\n"
              << "scope:\n";
    for (const auto& s : rec.scope) std::cout << "  - " << s << "\n";
}

static void cmd_consent_show(int argc, char** argv) {
    if (argc < 4) { std::cerr << "Usage: consent show <id>\n"; return; }
    amr::ConsentManager cm(sessions_root());
    amr::ConsentRecord r;
    if (!cm.load_consent(argv[3], r)) { std::cerr << "Not found\n"; return; }
    std::cout << "consent_id:    " << r.consent_id << "\n"
              << "customer_id:   " << r.customer_id << "\n"
              << "target_serial: " << r.target_serial << "\n"
              << "operation:     " << r.operation << "\n"
              << "created_at:    " << r.created_at << "\n"
              << "expires_at:    " << r.expires_at << "\n"
              << "revoked:       " << (r.revoked ? "yes" : "no") << "\n"
              << "valid:         " << (cm.is_valid(argv[3]) ? "yes" : "no") << "\n";
    if (r.revoked) {
        std::cout << "revoked_at:    " << r.revoked_at << "\n"
                  << "revoked_reason: " << r.revoked_reason << "\n";
    }
    std::cout << "scope:\n";
    for (const auto& s : r.scope) std::cout << "  - " << s << "\n";
}

static void cmd_consent_list() {
    amr::ConsentManager cm(sessions_root());
    auto list = cm.list_consents();
    std::cout << "Total consents: " << list.size() << "\n";
    for (const auto& r : list) {
        std::cout << "  " << r.consent_id
                  << " customer=" << r.customer_id
                  << " serial=" << r.target_serial
                  << " valid=" << (cm.is_valid(r.consent_id) ? "yes" : "no")
                  << "\n";
    }
}

static void cmd_consent_revoke(int argc, char** argv) {
    if (argc < 5) { std::cerr << "Usage: consent revoke <id> <reason>\n"; return; }
    amr::ConsentManager cm(sessions_root());
    std::cout << (cm.revoke_consent(argv[3], argv[4]) ? "Revoked.\n" : "Failed.\n");
}

static void cmd_backup(int argc, char** argv) {
    if (argc < 5) {
        std::cerr << "Usage: backup <consent_id> <password> <remote1> [remote2...] [--max-bytes N]\n";
        return;
    }
    std::string cid = argv[2];
    std::string password = argv[3];
    std::vector<std::string> paths;
    uint64_t max_bytes = 100ULL * 1024 * 1024;
    for (int i = 4; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--max-bytes" && i + 1 < argc) {
            max_bytes = std::strtoull(argv[++i], nullptr, 10);
        } else {
            paths.push_back(a);
        }
    }

    amr::ConsentManager cm(sessions_root());
    amr::ConsentRecord rec;
    if (!cm.load_consent(cid, rec)) { std::cerr << "Consent not found\n"; return; }

    amr::RootBridge rb;
    amr::SafetyGate sg;
    amr::AuditLog audit(audit_path());
    amr::AdbModule adb(&rb, &sg, &audit);
    amr::BackupEngine engine(&cm, &adb, &sg, &audit);

    sg.set_customer_context(rec.customer_id, rec.target_serial);
    if (!adb.ensure_server()) { std::cerr << "adb unavailable\n"; return; }

    auto r = engine.backup(cid, password, paths, max_bytes);
    if (!r.ok) { std::cerr << "Backup failed: " << r.reason << "\n"; return; }
    std::cout << "Backup OK\n"
              << "  backup_id:   " << r.backup_id << "\n"
              << "  backup_dir:  " << r.backup_dir << "\n"
              << "  files:       " << r.files_backed_up << "\n"
              << "  bytes_plain: " << r.bytes_plain << "\n"
              << "  bytes_enc:   " << r.bytes_encrypted << "\n"
              << "  skipped:     " << r.files_skipped << "\n";
}

static void cmd_verify(int argc, char** argv) {
    if (argc < 3) { std::cerr << "Usage: verify <backup_dir> [password]\n"; return; }
    std::string dir = argv[2];
    std::string password = (argc >= 4) ? argv[3] : "";

    amr::RootBridge rb;
    amr::SafetyGate sg;
    amr::ConsentManager cm(sessions_root());
    amr::AdbModule adb(&rb, &sg, nullptr);
    amr::BackupEngine engine(&cm, &adb, &sg, nullptr);

    amr::BackupVerifyResult v;
    if (password.empty()) v = engine.verify(dir);
    else v = engine.verify_with_password(dir, password);

    std::cout << "Verify " << (v.ok ? "OK" : "FAILED") << "\n"
              << "  verified: " << v.files_verified << "\n"
              << "  failed:   " << v.files_failed << "\n";
    for (const auto& f : v.failures) std::cout << "  FAIL: " << f << "\n";
}

static void cmd_restore(int argc, char** argv) {
    if (argc < 5) {
        std::cerr << "Usage: restore <backup_dir> <password> <target_dir>\n";
        return;
    }
    amr::RootBridge rb;
    amr::SafetyGate sg;
    amr::ConsentManager cm(sessions_root());
    amr::AdbModule adb(&rb, &sg, nullptr);
    amr::BackupEngine engine(&cm, &adb, &sg, nullptr);

    auto r = engine.restore(argv[2], argv[3], argv[4]);
    if (!r.ok) {
        std::cerr << "Restore failed: " << r.reason << "\n";
        for (const auto& f : r.failures) std::cerr << "  FAIL: " << f << "\n";
        return;
    }
    std::cout << "Restore OK\n"
              << "  files:      " << r.files_restored << "\n"
              << "  bytes:      " << r.bytes_restored << "\n"
              << "  target_dir: " << argv[4] << "\n";
}

int main(int argc, char** argv) {
    if (argc < 2) { usage(argv[0]); return 2; }
    std::string cmd = argv[1];

    if (cmd == "detect") {
        cmd_detect(argc, argv);
    } else if (cmd == "diag") {
        cmd_diag(argc, argv);
    } else if (cmd == "mtp") {
        cmd_mtp(argc, argv);
    } else if (cmd == "consent") {
        if (argc < 3) { usage(argv[0]); return 2; }
        std::string sub = argv[2];
        if (sub == "create") cmd_consent_create(argc, argv);
        else if (sub == "show") cmd_consent_show(argc, argv);
        else if (sub == "list") cmd_consent_list();
        else if (sub == "revoke") cmd_consent_revoke(argc, argv);
        else { usage(argv[0]); return 2; }
    } else if (cmd == "backup") {
        cmd_backup(argc, argv);
    } else if (cmd == "verify") {
        cmd_verify(argc, argv);
    } else if (cmd == "restore") {
        cmd_restore(argc, argv);
    } else if (cmd == "help" || cmd == "--help" || cmd == "-h") {
        usage(argv[0]);
        return 0;
    } else {
        usage(argv[0]);
        return 2;
    }
    return 0;
}
