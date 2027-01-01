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

int main() {
    if (!amr::test::require_target("R9KX5033WBB", "test_backup_engine")) {
        return 77;
    }

    std::string root = tmpdir() + "/amr_backup_test_" + std::to_string(::getpid());
    std::string audit_path = tmpdir() + "/amr_backup_audit.log";
    std::remove(audit_path.c_str());

    amr::ConsentManager cm(root);
    amr::RootBridge rb;
    amr::SafetyGate sg;
    amr::AuditLog audit(audit_path);
    amr::AdbModule adb(&rb, &sg, &audit);
    amr::BackupEngine engine(&cm, &adb, &sg, &audit);

    // 1) Non-existent consent → fails
    {
        auto r = engine.backup("nonexistent", "Pwd", {"/system/etc/hosts"});
        CHECK(!r.ok);
    }

    // 2) Create valid consent
    std::string cid;
    {
        amr::ConsentRecord rec;
        rec.customer_id = "CUST_BACKUP_TEST";
        rec.target_serial = "R9KX5033WBB";
        rec.operation = "backup";
        rec.scope = {"system"};
        rec.expires_at = amr::ConsentManager::iso8601_add_hours(24);
        cid = cm.create_consent(rec);
        CHECK(!cid.empty());
    }

    // 3) No customer context → fails
    {
        auto r = engine.backup(cid, "TestPwd123!", {"/system/etc/hosts"});
        CHECK(!r.ok);
    }

    // 4) Wrong customer context → fails
    {
        sg.set_customer_context("WRONG", "WRONG");
        auto r = engine.backup(cid, "TestPwd123!", {"/system/etc/hosts"});
        CHECK(!r.ok);
        sg.clear_customer_context();
    }

    // 5) Set correct context + ensure adb
    sg.set_customer_context("CUST_BACKUP_TEST", "R9KX5033WBB");
    CHECK(adb.ensure_server());

    // 6) Run backup
    amr::BackupResult br;
    {
        br = engine.backup(cid, "TestPwd123!", {"/system/etc/hosts"}, 1024 * 1024);
        std::cout << "backup: ok=" << br.ok
                  << " files=" << br.files_backed_up
                  << " bytes_plain=" << br.bytes_plain
                  << " bytes_enc=" << br.bytes_encrypted
                  << " skipped=" << br.files_skipped
                  << " reason='" << br.reason << "'\n";
        CHECK(br.ok);
        CHECK(br.files_backed_up >= 1);
        CHECK(br.bytes_plain > 0);
        CHECK(!br.backup_id.empty());
        CHECK(!br.backup_dir.empty());
    }

    // 7) verify() without password (SHA of encrypted file)
    {
        auto v = engine.verify(br.backup_dir);
        std::cout << "verify: ok=" << v.ok
                  << " verified=" << v.files_verified
                  << " failed=" << v.files_failed << "\n";
        CHECK(v.ok);
        CHECK(v.files_verified >= 1);
        CHECK(v.files_failed == 0);
    }

    // 8) verify_with_password() correct
    {
        auto v = engine.verify_with_password(br.backup_dir, "TestPwd123!");
        std::cout << "verify_with_password: ok=" << v.ok
                  << " verified=" << v.files_verified
                  << " failed=" << v.files_failed << "\n";
        CHECK(v.ok);
        CHECK(v.files_verified >= 1);
    }

    // 9) verify_with_password() wrong password
    {
        auto v = engine.verify_with_password(br.backup_dir, "WrongPwd");
        CHECK(!v.ok);
        CHECK(v.files_failed >= 1);
    }

    // 10) Tamper with encrypted file → verify fails
    {
        std::string enc_path = br.backup_dir + "/0001.enc";
        FILE* f = std::fopen(enc_path.c_str(), "r+b");
        if (f) {
            unsigned char b = 0;
            std::fread(&b, 1, 1, f);
            b ^= 0xff;
            std::fseek(f, 0, SEEK_SET);
            std::fwrite(&b, 1, 1, f);
            std::fclose(f);

            auto v = engine.verify(br.backup_dir);
            CHECK(!v.ok);
            CHECK(v.files_failed >= 1);
        }
    }

    // 11) Backup with tiny max_bytes → skips
    {
        auto r2 = engine.backup(cid, "TestPwd123!", {"/system/etc/hosts"}, 10);
        std::cout << "tiny_max: ok=" << r2.ok
                  << " skipped=" << r2.files_skipped << "\n";
        CHECK(!r2.ok);
        CHECK(r2.files_skipped >= 1);
    }

    // 12) Revoked consent → fails
    {
        CHECK(cm.revoke_consent(cid, "test_done"));
        auto r3 = engine.backup(cid, "TestPwd123!", {"/system/etc/hosts"});
        CHECK(!r3.ok);
    }

    // Cleanup
    ::system(("rm -rf '" + root + "'").c_str());
    std::remove(audit_path.c_str());

    std::cout << "test_backup_engine: passed=" << g_passed
              << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
