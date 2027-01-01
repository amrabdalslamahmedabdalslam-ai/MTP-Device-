#include <amr/audit_log.hpp>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>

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

static std::string test_path() {
    const char* tmpdir = std::getenv("TMPDIR");
    if (tmpdir && tmpdir[0]) {
        return std::string(tmpdir) + "/amr_test_audit.log";
    }
    return "amr_test_audit.log";
}

int main() {
    const std::string path = test_path();
    std::remove(path.c_str());

    amr::AuditLog log(path);

    amr::AuditLog::Entry e1;
    e1.timestamp = "2027-01-01T00:00:00Z";
    e1.operation = "exec_root";
    e1.command = "id";
    e1.exit_code = 0;
    e1.result = "ok";
    e1.details = "uid=0";

    CHECK(log.append(e1));

    amr::AuditLog::Entry e2;
    e2.timestamp = "2027-01-01T00:00:01Z";
    e2.operation = "safety_check";
    e2.command = "fastboot -w";
    e2.exit_code = 0;
    e2.result = "denied";
    e2.details = "denylist match";

    CHECK(log.append(e2));

    std::ifstream f(path);
    CHECK(f.good());
    std::string line1, line2;
    CHECK(static_cast<bool>(std::getline(f, line1)));
    CHECK(static_cast<bool>(std::getline(f, line2)));

    CHECK(line1.find("\"operation\":\"exec_root\"") != std::string::npos);
    CHECK(line1.find("\"command\":\"id\"") != std::string::npos);
    CHECK(line1.find("\"result\":\"ok\"") != std::string::npos);
    CHECK(line2.find("\"result\":\"denied\"") != std::string::npos);
    CHECK(line2.find("\"command\":\"fastboot -w\"") != std::string::npos);

    std::string ts = amr::AuditLog::now_iso8601();
    CHECK(ts.length() == 20);
    CHECK(ts[4]  == '-');
    CHECK(ts[7]  == '-');
    CHECK(ts[10] == 'T');
    CHECK(ts[13] == ':');
    CHECK(ts[16] == ':');
    CHECK(ts[19] == 'Z');

    amr::AuditLog::Entry e3;
    e3.timestamp = "2027-01-01T00:00:02Z";
    e3.operation = "test";
    e3.command = "echo \"hello\nworld\"";
    e3.result = "ok";
    std::string j = amr::AuditLog::to_json_line(e3);
    CHECK(j.find("\\\"hello") != std::string::npos);
    CHECK(j.find("\\nworld") != std::string::npos);

    std::remove(path.c_str());

    std::cout << "audit_log: passed=" << g_passed
              << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
