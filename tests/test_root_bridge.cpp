#include <amr/root_bridge.hpp>
#include <iostream>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond) do { \
    if (cond) { g_passed++; } \
    else { \
        g_failed++; \
        std::cerr << "FAIL: " << #cond \
                  << " at " << __FILE__ << ":" << __LINE__ << "\n"; \
    } \
} while (0)

int main() {
    amr::RootBridge rb;

    CHECK(rb.probe_root());

    {
        auto r = rb.exec_root("id");
        CHECK(r.ok);
        CHECK(r.stdout_data.find("uid=0") != std::string::npos);
        CHECK(r.stdout_data.find("u:r:ksu:s0") != std::string::npos);
    }

    {
        auto r = rb.exec_root("echo hello");
        CHECK(r.ok);
        CHECK(r.stdout_data == "hello\n");
    }

    {
        auto r = rb.exec_root("false");
        CHECK(!r.ok);
        CHECK(r.exit_code != 0);
    }

    {
        auto r = rb.exec_root("nonexistent_command_xyz_123");
        CHECK(!r.ok);
        CHECK(r.exit_code != 0);
    }

    {
        auto r = rb.exec_root("cat /proc/version");
        CHECK(r.ok);
        CHECK(!r.stdout_data.empty());
        CHECK(r.stdout_data.find("Linux version") != std::string::npos);
    }

    {
        auto r = rb.exec_root("getprop ro.boot.em.model");
        CHECK(r.ok);
        CHECK(r.stdout_data.find("SM-T509") != std::string::npos);
    }

    std::cout << "root_bridge: passed=" << g_passed
              << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
