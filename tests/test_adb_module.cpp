#include <amr/adb_module.hpp>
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
    std::string log_path = tmpdir() + "/amr_test_adb_audit.log";
    std::remove(log_path.c_str());
    amr::AuditLog al(log_path);
    amr::AdbModule adb(&rb, &sg, &al);

    CHECK(adb.ensure_server());
    auto devs = adb.devices();
    CHECK(!devs.empty());

    amr::AdbDevice a05s;
    bool found = false;
    for (const auto& d : devs) {
        if (d.serial == "R9KX5033WBB") { a05s = d; found = true; break; }
    }
    CHECK(found);
    CHECK(a05s.state == "device");
    CHECK(a05s.model.find("A057F") != std::string::npos);
    CHECK(a05s.device == "a05s");

    {
        auto r = adb.shell("R9KX5033WBB", "getprop ro.product.model");
        CHECK(r.denied);
        CHECK(!r.ok);
    }

    sg.set_customer_context("CUST_TEST_001", "R9KX5033WBB");
    CHECK(sg.is_customer_context_active());

    {
        auto r = adb.shell("WRONG_SERIAL", "getprop ro.product.model");
        CHECK(r.denied);
    }

    {
        auto r = adb.shell("R9KX5033WBB", "getprop ro.product.model");
        CHECK(!r.denied);
        CHECK(r.ok);
        CHECK(r.stdout_data.find("A057F") != std::string::npos);
    }

    {
        auto r = adb.shell("R9KX5033WBB", "rm -rf /data");
        CHECK(r.denied);
        CHECK(!r.ok);
    }

    {
        auto r = adb.shell("R9KX5033WBB", "install /tmp/foo.apk");
        CHECK(r.denied);
        CHECK(r.deny_reason.find("CONSENT_REQUIRED") != std::string::npos);
    }

    {
        std::string model = adb.getprop("R9KX5033WBB", "ro.product.model");
        CHECK(model.find("A057F") != std::string::npos);
    }
    {
        std::string ver = adb.getprop("R9KX5033WBB", "ro.build.version.release");
        std::cout << "ro.build.version.release = " << ver << "\n";
        {
        int v = std::atoi(ver.c_str());
        CHECK(v >= 10 && v <= 20);
    }
    }
    {
        std::string serialno = adb.getprop("R9KX5033WBB", "ro.serialno");
        std::cout << "ro.serialno = " << serialno << "\n";
        CHECK(!serialno.empty());
    }

    {
        std::ifstream f(log_path);
        CHECK(f.good());
        std::string line;
        int lines = 0;
        bool has_ok = false, has_denied = false;
        while (std::getline(f, line)) {
            lines++;
            if (line.find("\"result\":\"ok\"") != std::string::npos) has_ok = true;
            if (line.find("\"result\":\"denied\"") != std::string::npos) has_denied = true;
        }
        std::cout << "audit lines: " << lines << "\n";
        CHECK(has_ok);
        CHECK(has_denied);
    }

    std::remove(log_path.c_str());

    std::cout << "test_adb_module: passed=" << g_passed
              << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
