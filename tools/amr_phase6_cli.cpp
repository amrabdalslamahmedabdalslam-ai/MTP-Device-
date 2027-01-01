#include <amr/backup_engine.hpp>
#include <amr/consent.hpp>
#include <amr/adb_module.hpp>
#include <amr/safety_gate.hpp>
#include <amr/audit_log.hpp>
#include <amr/root_bridge.hpp>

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
    return base + "/amr_phase6_audit.log";
}

static void usage(const char* argv0) {
    std::cerr
        << "Usage: " << argv0 << " <command> [args]\n\n"
        << "Commands:\n"
        << "  consent create <customer_id> <serial> <hours> <scope1> [scope2...]\n"
        << "  consent show <consent_id>\n"
        << "  consent list\n"
        << "  consent revoke <consent_id> <reason>\n"
        << "  backup <consent_id> <password> <remote1> [remote2...] [--max-bytes N]\n"
        << "  verify <backup_dir> [password]\n"
        << "  restore <backup_dir> <password> <target_dir>\n";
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

    std::cout << "consent_id: " << cid << "\n";
    std::cout << "expires_at: " << rec.expires_at << "\n";
    std::cout << "scope:\n";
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
    if (cmd == "consent") {
        if (argc < 3) { usage(argv[0]); return 2; }
        std::string sub = argv[2];
        if (sub == "create") cmd_consent_create(argc, argv);
        else if (sub == "show") cmd_consent_show(argc, argv);
        else if (sub == "list") cmd_consent_list();
        else if (sub == "revoke") cmd_consent_revoke(argc, argv);
        else { usage(argv[0]); return 2; }
    } else if (cmd == "backup") cmd_backup(argc, argv);
    else if (cmd == "verify") cmd_verify(argc, argv);
    else if (cmd == "restore") cmd_restore(argc, argv);
    else { usage(argv[0]); return 2; }
    return 0;
}
