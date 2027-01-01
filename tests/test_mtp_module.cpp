#include <amr/mtp_module.hpp>
#include <amr/root_bridge.hpp>
#include <amr/test_helpers.hpp>
#include <amr/safety_gate.hpp>
#include <amr/audit_log.hpp>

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
    if (!amr::test::require_target("R9KX5033WBB", "test_adb_module")) {
        return 77;
    }

    amr::RootBridge rb;
    amr::SafetyGate sg;
    std::string log_path = tmpdir() + "/amr_test_mtp_audit.log";
    std::remove(log_path.c_str());
    amr::AuditLog audit(log_path);
    amr::MtpModule mtp(&rb, &sg, &audit);

    amr::MtpDevice dev;
    CHECK(mtp.detect(dev));
    CHECK(dev.connected);
    CHECK(dev.vid == "04e8");
    CHECK(dev.pid == "6860");
    CHECK(dev.vendor == "Samsung");
    std::cout << "detected: " << dev.vendor << " " << dev.product
              << " (" << dev.vid << ":" << dev.pid << ")\n";

    auto folders = mtp.list_folders();
    std::cout << "folders: " << folders.size() << "\n";
    CHECK(folders.size() >= 1);

    auto summary = mtp.list_files_summary(3, 50);
    std::cout << "files: total=" << summary.total_files
              << " bytes=" << summary.total_bytes
              << " sample=" << summary.sample.size()
              << " capped=" << (summary.capped ? "yes" : "no") << "\n";
    CHECK(summary.parsed_ok);
    CHECK(summary.total_files >= 1);
    CHECK(summary.total_bytes > 0);
    CHECK(summary.sample.size() <= 3);
    CHECK(!summary.mtp_serial.empty());

    sg.clear_customer_context();
    {
        auto r = mtp.getfile(1, "/tmp/dummy.jpg");
        CHECK(r.denied);
    }
    {
        auto r = mtp.delfile(1);
        CHECK(r.denied);
    }
    {
        auto r = mtp.sendfile("/tmp/dummy.jpg", 0);
        CHECK(r.denied);
    }

    sg.set_customer_context("CUST_TEST_MTP", "R9KX5033WBB");
    {
        auto r = mtp.getfile(1, "/tmp/dummy.jpg");
        CHECK(r.denied);
    }
    {
        auto r = mtp.delfile(1);
        CHECK(r.denied);
    }
    {
        auto r = mtp.sendfile("/tmp/dummy.jpg", 0);
        CHECK(r.denied);
    }

    {
        std::ifstream f(log_path);
        CHECK(f.good());
        int lines = 0;
        bool has_denied = false;
        std::string line;
        while (std::getline(f, line)) {
            lines++;
            if (line.find("\"result\":\"denied\"") != std::string::npos)
                has_denied = true;
        }
        std::cout << "audit lines: " << lines << "\n";
        CHECK(lines >= 3);
        CHECK(has_denied);
    }

    std::remove(log_path.c_str());
    std::cout << "test_mtp_module: passed=" << g_passed
              << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
