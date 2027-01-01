#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
cd ~/MTP-Device-

mkdir -p include/amr src tests

# ─── CMakeLists.txt ───────────────────────────────────────────
cat > CMakeLists.txt << 'CMAKE_EOF'
cmake_minimum_required(VERSION 3.16)
project(amr_mobile_unlocker VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_compile_options(-Wall -Wextra -Werror)

add_library(amr_core STATIC
    src/root_bridge.cpp
    src/safety_gate.cpp
    src/audit_log.cpp
)

target_include_directories(amr_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

enable_testing()

add_executable(test_root_bridge tests/test_root_bridge.cpp)
target_link_libraries(test_root_bridge PRIVATE amr_core)
add_test(NAME root_bridge COMMAND test_root_bridge)

add_executable(test_safety_gate tests/test_safety_gate.cpp)
target_link_libraries(test_safety_gate PRIVATE amr_core)
add_test(NAME safety_gate COMMAND test_safety_gate)

add_executable(test_audit_log tests/test_audit_log.cpp)
target_link_libraries(test_audit_log PRIVATE amr_core)
add_test(NAME audit_log COMMAND test_audit_log)
CMAKE_EOF

# ─── include/amr/root_bridge.hpp ──────────────────────────────
cat > include/amr/root_bridge.hpp << 'RB_HPP_EOF'
#pragma once

#include <string>

namespace amr {

struct ExecResult {
    int exit_code = -1;
    std::string stdout_data;
    std::string stderr_data;
    bool ok = false;
};

class RootBridge {
public:
    // Executes command via `su -c "<cmd>"`.
    // Falls back to `su -W -c "<cmd>"` on first failure (BakaSU-specific).
    ExecResult exec_root(const std::string& cmd);

    // Returns true if root is available (probes via `id` and checks uid=0).
    bool probe_root();
};

} // namespace amr
RB_HPP_EOF

# ─── include/amr/safety_gate.hpp ──────────────────────────────
cat > include/amr/safety_gate.hpp << 'SG_HPP_EOF'
#pragma once

#include <string>
#include <vector>

namespace amr {

enum class VerdictType {
    ALLOW,
    DENY,
    CONSENT_REQUIRED,
};

class SafetyGate {
public:
    struct Verdict {
        VerdictType type;
        std::string reason;
    };

    SafetyGate();
    Verdict check(const std::string& cmd);

private:
    std::vector<std::string> denylist_;
    std::vector<std::string> allowlist_;
    std::vector<std::string> consent_required_;

    static bool matches(const std::string& lower_cmd, const std::string& pattern);
    static std::string to_lower(const std::string& s);
};

} // namespace amr
SG_HPP_EOF

# ─── include/amr/audit_log.hpp ────────────────────────────────
cat > include/amr/audit_log.hpp << 'AL_HPP_EOF'
#pragma once

#include <string>

namespace amr {

class AuditLog {
public:
    struct Entry {
        std::string timestamp;
        std::string operation;
        std::string command;
        std::string target_serial;
        std::string customer_id;
        int exit_code = 0;
        std::string result;
        std::string details;
    };

    explicit AuditLog(const std::string& path);

    bool append(const Entry& entry);

    static std::string now_iso8601();
    static std::string to_json_line(const Entry& entry);

private:
    std::string path_;

    static std::string escape_json(const std::string& s);
};

} // namespace amr
AL_HPP_EOF

# ─── src/root_bridge.cpp ──────────────────────────────────────
cat > src/root_bridge.cpp << 'RB_CPP_EOF'
#include <amr/root_bridge.hpp>

#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <utility>
#include <vector>

namespace amr {

namespace {

struct PipePair {
    int read_fd = -1;
    int write_fd = -1;
    void close_write() { if (write_fd >= 0) { ::close(write_fd); write_fd = -1; } }
    void close_read()  { if (read_fd  >= 0) { ::close(read_fd);  read_fd  = -1; } }
    void close_all()   { close_write(); close_read(); }
};

bool make_pipe(PipePair& p) {
    int fds[2];
    if (::pipe(fds) != 0) return false;
    p.read_fd = fds[0];
    p.write_fd = fds[1];
    return true;
}

std::string read_all(int fd) {
    std::string out;
    char buf[4096];
    ssize_t n;
    while ((n = ::read(fd, buf, sizeof(buf))) > 0) {
        out.append(buf, static_cast<size_t>(n));
    }
    return out;
}

ExecResult run_with_su(const std::vector<std::string>& su_args) {
    PipePair out_p, err_p;
    if (!make_pipe(out_p) || !make_pipe(err_p)) {
        ExecResult r;
        r.exit_code = -1;
        r.stderr_data = "pipe() failed";
        return r;
    }

    pid_t pid = ::fork();
    if (pid < 0) {
        ExecResult r;
        r.exit_code = -1;
        r.stderr_data = "fork() failed";
        out_p.close_all();
        err_p.close_all();
        return r;
    }

    if (pid == 0) {
        ::dup2(out_p.write_fd, STDOUT_FILENO);
        ::dup2(err_p.write_fd, STDERR_FILENO);
        out_p.close_all();
        err_p.close_all();

        std::vector<char*> argv;
        argv.reserve(su_args.size() + 1);
        for (const auto& a : su_args) {
            argv.push_back(const_cast<char*>(a.c_str()));
        }
        argv.push_back(nullptr);

        ::execvp(argv[0], argv.data());
        std::perror("execvp");
        ::_exit(127);
    }

    out_p.close_write();
    err_p.close_write();

    std::string out_data = read_all(out_p.read_fd);
    std::string err_data = read_all(err_p.read_fd);
    out_p.close_all();
    err_p.close_all();

    int status = 0;
    ::waitpid(pid, &status, 0);

    ExecResult r;
    r.stdout_data = std::move(out_data);
    r.stderr_data = std::move(err_data);
    if (WIFEXITED(status)) {
        r.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        r.exit_code = 128 + WTERMSIG(status);
    } else {
        r.exit_code = -1;
    }
    r.ok = (r.exit_code == 0);
    return r;
}

} // namespace

ExecResult RootBridge::exec_root(const std::string& cmd) {
    ExecResult r = run_with_su({"su", "-c", cmd});
    if (r.ok) return r;

    ExecResult r2 = run_with_su({"su", "-W", "-c", cmd});
    if (r2.ok) return r2;

    return r;
}

bool RootBridge::probe_root() {
    ExecResult r = exec_root("id");
    if (!r.ok) return false;
    return r.stdout_data.find("uid=0") != std::string::npos;
}

} // namespace amr
RB_CPP_EOF

# ─── src/safety_gate.cpp ──────────────────────────────────────
cat > src/safety_gate.cpp << 'SG_CPP_EOF'
#include <amr/safety_gate.hpp>

#include <algorithm>
#include <cctype>

namespace amr {

SafetyGate::SafetyGate() {
    // HARD DENY — always rejected (cannot be overridden by consent)
    denylist_ = {
        "fastboot -w",
        "fastboot erase",
        "fastboot format",
        "fastboot flashing unlock",
        "fastboot oem unlock",
        "recovery --wipe_data",
        "wipe_data",
        "erase_data",
        "pm clear",
        "adb shell rm -rf /data",
        "adb shell rm -rf /sdcard",
        "dd of=/dev/block/",
        "locksettings set-",
        "locksettings clear",
        "factory reset",
        "frp bypass",
        "adb shell am force-stop com.google.android.gms",
    };

    // CONSENT REQUIRED — require explicit customer/user consent
    consent_required_ = {
        "fastboot flash",
        "fastboot reboot",
        "adb install",
        "adb uninstall",
        "adb push",
        "adb pull",
        "adb reboot",
        "adb shell pm install",
        "adb shell am",
        "adb shell settings put",
        "adb shell content",
        "adb shell dumpsys battery set",
    };

    // ALLOW — read-only diagnostics
    allowlist_ = {
        "id",
        "whoami",
        "uname",
        "getprop",
        "cat /proc/",
        "cat /sys/",
        "cat /data/misc/",
        "ls",
        "ps",
        "netstat",
        "ss",
        "ip addr",
        "ip route",
        "df",
        "free",
        "adb devices",
        "adb get-state",
        "adb shell getprop",
        "adb shell pm list",
        "adb shell dumpsys",
        "adb shell ls",
        "adb shell cat /proc/",
        "adb shell cat /sys/",
        "fastboot devices",
        "fastboot getvar",
        "fastboot oem device-info",
    };
}

SafetyGate::Verdict SafetyGate::check(const std::string& cmd) {
    std::string lower = to_lower(cmd);

    for (const auto& pat : denylist_) {
        if (matches(lower, pat)) {
            return {VerdictType::DENY,
                    "DENIED: matches denylist pattern '" + pat + "'"};
        }
    }

    for (const auto& pat : consent_required_) {
        if (matches(lower, pat)) {
            return {VerdictType::CONSENT_REQUIRED,
                    "CONSENT_REQUIRED: matches pattern '" + pat + "'"};
        }
    }

    for (const auto& pat : allowlist_) {
        if (matches(lower, pat)) {
            return {VerdictType::ALLOW,
                    "ALLOWED: matches allowlist pattern '" + pat + "'"};
        }
    }

    return {VerdictType::CONSENT_REQUIRED,
            "CONSENT_REQUIRED: no allowlist match (conservative default)"};
}

bool SafetyGate::matches(const std::string& lower_cmd, const std::string& pattern) {
    if (pattern.empty()) return false;

    if (pattern.back() == '/' || pattern.find(' ') != std::string::npos) {
        return lower_cmd.find(pattern) != std::string::npos;
    }

    size_t pos = 0;
    while ((pos = lower_cmd.find(pattern, pos)) != std::string::npos) {
        bool left_ok = (pos == 0) ||
                       !std::isalnum(static_cast<unsigned char>(lower_cmd[pos - 1]));
        size_t end = pos + pattern.size();
        bool right_ok = (end == lower_cmd.size()) ||
                        !std::isalnum(static_cast<unsigned char>(lower_cmd[end]));
        if (left_ok && right_ok) return true;
        pos = end;
    }
    return false;
}

std::string SafetyGate::to_lower(const std::string& s) {
    std::string out = s;
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

} // namespace amr
SG_CPP_EOF

# ─── src/audit_log.cpp ────────────────────────────────────────
cat > src/audit_log.cpp << 'AL_CPP_EOF'
#include <amr/audit_log.hpp>

#include <chrono>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace amr {

AuditLog::AuditLog(const std::string& path) : path_(path) {}

bool AuditLog::append(const Entry& e) {
    std::ofstream f(path_, std::ios::app);
    if (!f) return false;
    f << to_json_line(e) << "\n";
    return f.good();
}

std::string AuditLog::to_json_line(const Entry& e) {
    std::ostringstream oss;
    oss << "{"
        << "\"timestamp\":\"" << escape_json(e.timestamp) << "\","
        << "\"operation\":\"" << escape_json(e.operation) << "\","
        << "\"command\":\"" << escape_json(e.command) << "\","
        << "\"target_serial\":\"" << escape_json(e.target_serial) << "\","
        << "\"customer_id\":\"" << escape_json(e.customer_id) << "\","
        << "\"exit_code\":" << e.exit_code << ","
        << "\"result\":\"" << escape_json(e.result) << "\","
        << "\"details\":\"" << escape_json(e.details) << "\""
        << "}";
    return oss.str();
}

std::string AuditLog::escape_json(const std::string& s) {
    std::ostringstream oss;
    for (char c : s) {
        switch (c) {
            case '"':  oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\n': oss << "\\n";  break;
            case '\r': oss << "\\r";  break;
            case '\t': oss << "\\t";  break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    oss << "\\u" << std::hex << std::setw(4)
                        << std::setfill('0') << static_cast<int>(c);
                } else {
                    oss << c;
                }
        }
    }
    return oss.str();
}

std::string AuditLog::now_iso8601() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm_val{};
    ::gmtime_r(&t, &tm_val);
    std::ostringstream oss;
    oss << std::put_time(&tm_val, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

} // namespace amr
AL_CPP_EOF

# ─── tests/test_root_bridge.cpp ───────────────────────────────
cat > tests/test_root_bridge.cpp << 'T_RB_EOF'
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
T_RB_EOF

# ─── tests/test_safety_gate.cpp ───────────────────────────────
cat > tests/test_safety_gate.cpp << 'T_SG_EOF'
#include <amr/safety_gate.hpp>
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
    amr::SafetyGate sg;
    using VT = amr::VerdictType;

    CHECK(sg.check("fastboot -w").type == VT::DENY);
    CHECK(sg.check("adb shell rm -rf /data").type == VT::DENY);
    CHECK(sg.check("fastboot erase userdata").type == VT::DENY);
    CHECK(sg.check("locksettings clear").type == VT::DENY);
    CHECK(sg.check("fastboot format userdata").type == VT::DENY);
    CHECK(sg.check("dd of=/dev/block/mmcblk0").type == VT::DENY);
    CHECK(sg.check("adb shell pm clear com.android.settings").type == VT::DENY);
    CHECK(sg.check("factory reset").type == VT::DENY);
    CHECK(sg.check("frp bypass").type == VT::DENY);

    CHECK(sg.check("id").type == VT::ALLOW);
    CHECK(sg.check("whoami").type == VT::ALLOW);
    CHECK(sg.check("getprop ro.product.model").type == VT::ALLOW);
    CHECK(sg.check("cat /proc/cpuinfo").type == VT::ALLOW);
    CHECK(sg.check("ls /system").type == VT::ALLOW);
    CHECK(sg.check("ps aux").type == VT::ALLOW);
    CHECK(sg.check("adb devices").type == VT::ALLOW);
    CHECK(sg.check("adb shell getprop ro.product.model").type == VT::ALLOW);
    CHECK(sg.check("fastboot getvar all").type == VT::ALLOW);
    CHECK(sg.check("fastboot devices").type == VT::ALLOW);

    CHECK(sg.check("android").type != VT::ALLOW);

    CHECK(sg.check("fastboot flash boot boot.img").type == VT::CONSENT_REQUIRED);
    CHECK(sg.check("adb install app.apk").type == VT::CONSENT_REQUIRED);
    CHECK(sg.check("adb push file.txt /sdcard/").type == VT::CONSENT_REQUIRED);
    CHECK(sg.check("something unknown").type == VT::CONSENT_REQUIRED);

    std::cout << "safety_gate: passed=" << g_passed
              << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
T_SG_EOF

# ─── tests/test_audit_log.cpp ─────────────────────────────────
cat > tests/test_audit_log.cpp << 'T_AL_EOF'
#include <amr/audit_log.hpp>

#include <cstdio>
#include <fstream>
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
    const std::string path = "/tmp/amr_test_audit.log";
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
T_AL_EOF

echo "✅ Phase 1 files created:"
ls -R include src tests CMakeLists.txt
