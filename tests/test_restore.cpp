#include <amr/backup_engine.hpp>
#include <amr/consent.hpp>
#include <amr/adb_module.hpp>
#include <amr/safety_gate.hpp>
#include <amr/audit_log.hpp>
#include <amr/root_bridge.hpp>
#include <amr/test_helpers.hpp>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

static int g_passed = 0, g_failed = 0;
#define CHECK(cond) do { \
    if (cond) { g_passed++; } \
    else { g_failed++; \
        std::cerr << "FAIL: " << #cond \
                  << " at " << __FILE__ << ":" << __LINE__ << "\n"; } \
} while (0)

static std::string tmpdir() {
    const char* t = std::getenv("TMPDIR");
    return (t && t[0]) ? std::string(t) : std::string(".");
}

static std::string read_all(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return "";
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

int main() {
    if (!amr::test::require_target("R9KX5033WBB", "test_restore")) {
        return 77;
    }

    std::string root = tmpdir() + "/amr_restore_test_" + std::to_string(::getpid());
    std::string restore_dir = root + "_restored";
    std::string audit_path = tmpdir() + "/amr_restore_audit.log";
    std::remove(audit_path.c_str());

    amr::ConsentManager cm(root);
    amr::RootBridge rb;
    amr::SafetyGate sg;
    amr::AuditLog audit(audit_path);
    amr::AdbModule adb(&rb, &sg, &audit);
    amr::BackupEngine engine(&cm, &adb, &sg, &audit);

    // 1) Setup: consent + context + adb server
    std::string cid;
    {
        amr::ConsentRecord rec;
        rec.customer_id = "CUST_RESTORE_TEST";
        rec.target_serial = "R9KX5033WBB";
        rec.operation = "backup";
        rec.scope = {"system"};
        rec.expires_at = amr::ConsentManager::iso8601_add_hours(24);
        cid = cm.create_consent(rec);
        CHECK(!cid.empty());
    }
    sg.set_customer_context("CUST_RESTORE_TEST", "R9KX5033WBB");
    CHECK(adb.ensure_server());

    // 2) Run backup
    amr::BackupResult br = engine.backup(cid, "RestoreTest!1",
                                          {"/system/etc/hosts"}, 1024 * 1024);
    CHECK(br.ok);
    CHECK(br.files_backed_up >= 1);
    CHECK(br.bytes_plain > 0);
    std::cout << "backup: ok=" << br.ok
              << " files=" << br.files_backed_up
              << " bytes=" << br.bytes_plain << "\n";

    // 3) Restore with correct password
    amr::RestoreResult rr = engine.restore(br.backup_dir, "RestoreTest!1",
                                            restore_dir);
    std::cout << "restore: ok=" << rr.ok
              << " files=" << rr.files_restored
              << " failed=" << rr.files_failed
              << " bytes=" << rr.bytes_restored << "\n";
    CHECK(rr.ok);
    CHECK(rr.files_restored >= 1);
    CHECK(rr.files_failed == 0);
    CHECK(rr.bytes_restored == br.bytes_plain);

    // 4) Compare restored content to original via independent adb pull
    {
        sg.add_consent_op("adb pull");
        std::string orig_path = tmpdir() + "/amr_orig_hosts.txt";
        ::remove(orig_path.c_str());
        auto res = adb.pull("R9KX5033WBB", "/system/etc/hosts", orig_path);
        sg.clear_consent_ops();
        CHECK(res.ok);
        std::string orig = read_all(orig_path);
        std::string restored = read_all(restore_dir + "/hosts");
        CHECK(!orig.empty());
        CHECK(orig == restored);
        std::cout << "content match: orig_len=" << orig.size()
                  << " restored_len=" << restored.size() << "\n";
        ::remove(orig_path.c_str());
    }

    // 5) Restore with wrong password -> fails
    {
        std::string dir2 = root + "_restored_wrong";
        auto rr2 = engine.restore(br.backup_dir, "WrongPassword", dir2);
        CHECK(!rr2.ok);
        CHECK(rr2.files_failed >= 1);
        std::cout << "wrong_password: ok=" << rr2.ok
                  << " failed=" << rr2.files_failed << "\n";
        ::system(("rm -rf '" + dir2 + "'").c_str());
    }

    // 6) Restore to nested non-existent dir -> mkdirs works
    {
        std::string dir3 = root + "_restored_nested/deep/path";
        auto rr3 = engine.restore(br.backup_dir, "RestoreTest!1", dir3);
        CHECK(rr3.ok);
        CHECK(rr3.files_restored >= 1);
        std::cout << "nested_dir: ok=" << rr3.ok << "\n";
        ::system(("rm -rf '" + root + "_restored_nested'").c_str());
    }

    // 7) Empty password -> fails
    {
        std::string dir4 = root + "_restored_empty";
        auto rr4 = engine.restore(br.backup_dir, "", dir4);
        CHECK(!rr4.ok);
    }

    // 8) Empty target_dir -> fails
    {
        auto rr5 = engine.restore(br.backup_dir, "RestoreTest!1", "");
        CHECK(!rr5.ok);
    }

    // 9) Nonexistent backup_dir -> fails
    {
        auto rr6 = engine.restore(tmpdir() + "/nonexistent_backup_xyz",
                                   "RestoreTest!1", restore_dir + "_xxx");
        CHECK(!rr6.ok);
    }

    // Cleanup
    ::system(("rm -rf '" + root + "'").c_str());
    ::system(("rm -rf '" + restore_dir + "'").c_str());
    std::remove(audit_path.c_str());

    std::cout << "test_restore: passed=" << g_passed
              << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
