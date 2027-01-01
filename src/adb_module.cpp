#include <amr/adb_module.hpp>

#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <sstream>
#include <vector>

namespace amr {

namespace {

constexpr const char* kAdbBin = "/data/data/com.termux/files/usr/bin/adb";
constexpr const char* kTermuxHome = "/data/data/com.termux/files/home";

AdbShellResult run_adb_argv(const std::vector<std::string>& args) {
    AdbShellResult r;
    int out_pipe[2], err_pipe[2];
    if (::pipe(out_pipe) != 0) { r.stderr_data = "pipe out failed"; return r; }
    if (::pipe(err_pipe) != 0) {
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        r.stderr_data = "pipe err failed"; return r;
    }
    pid_t pid = ::fork();
    if (pid < 0) {
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);
        r.stderr_data = "fork failed"; return r;
    }
    if (pid == 0) {
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);
        std::vector<char*> argv;
        argv.reserve(args.size() + 2);
        argv.push_back(const_cast<char*>("adb"));  // argv[0] = "adb"
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        ::execv(kAdbBin, argv.data());   // explicit path, no PATH search
        std::perror("execv adb");
        ::_exit(127);
    }
    ::close(out_pipe[1]); ::close(err_pipe[1]);
    char buf[4096];
    ssize_t n;
    while ((n = ::read(out_pipe[0], buf, sizeof(buf))) > 0)
        r.stdout_data.append(buf, static_cast<size_t>(n));
    while ((n = ::read(err_pipe[0], buf, sizeof(buf))) > 0)
        r.stderr_data.append(buf, static_cast<size_t>(n));
    ::close(out_pipe[0]); ::close(err_pipe[0]);
    int status = 0;
    ::waitpid(pid, &status, 0);
    if (WIFEXITED(status)) r.exit_code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) r.exit_code = 128 + WTERMSIG(status);
    r.ok = (r.exit_code == 0);
    return r;
}

std::string trim(const std::string& s) {
    std::string out = s;
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' ||
                            out.back() == ' ' || out.back() == '\t'))
        out.pop_back();
    size_t start = 0;
    while (start < out.size() && (out[start] == ' ' || out[start] == '\t'))
        start++;
    if (start > 0) out.erase(0, start);
    return out;
}

} // namespace

AdbModule::AdbModule(RootBridge* rb, SafetyGate* sg, AuditLog* audit)
    : rb_(rb), sg_(sg), audit_(audit) {}

bool AdbModule::ensure_server() {
    if (!rb_) return false;

    // 1. Kill any user-owned server (from user context - correct auth)
    run_adb_argv({"kill-server"});
    ::usleep(250000);

    // 2. Kill any root-owned server
    {
        std::string cmd = std::string("HOME=") + kTermuxHome +
                          " ANDROID_USER_HOME=" + kTermuxHome + "/.android " +
                          kAdbBin + " kill-server";
        rb_->exec_root(cmd);
    }
    ::usleep(250000);

    // 3. Start root server
    {
        std::string cmd = std::string("HOME=") + kTermuxHome +
                          " ANDROID_USER_HOME=" + kTermuxHome + "/.android " +
                          kAdbBin + " start-server";
        auto r = rb_->exec_root(cmd);
        if (!r.ok) return false;
    }
    ::usleep(500000);

    // 4. Verify
    auto r = run_adb_argv({"devices"});
    return r.ok && r.stdout_data.find("\tdevice") != std::string::npos;
}

std::vector<AdbDevice> AdbModule::devices() {
    std::vector<AdbDevice> out;
    auto r = run_adb_argv({"devices", "-l"});
    if (!r.ok) return out;
    std::istringstream iss(r.stdout_data);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.empty()) continue;
        if (line.find("List of devices") != std::string::npos) continue;
        if (line.find("* daemon") != std::string::npos) continue;
        std::istringstream ls(line);
        std::string serial, state;
        if (!(ls >> serial >> state)) continue;
        AdbDevice d;
        d.serial = serial;
        d.state = state;
        d.raw_line = line;
        std::string tok;
        while (ls >> tok) {
            auto colon = tok.find(':');
            if (colon == std::string::npos) continue;
            std::string k = tok.substr(0, colon);
            std::string v = tok.substr(colon + 1);
            if (k == "product") d.product = v;
            else if (k == "model") d.model = v;
            else if (k == "device") d.device = v;
            else if (k == "transport_id") d.transport_id = v;
        }
        out.push_back(d);
    }
    return out;
}

AdbShellResult AdbModule::shell(const std::string& serial, const std::string& cmd) {
    AdbShellResult r;
    if (!sg_ || !sg_->is_customer_context_active()) {
        r.denied = true;
        r.deny_reason = "customer context not set";
        return r;
    }
    if (serial != sg_->target_serial()) {
        r.denied = true;
        r.deny_reason = "serial mismatch: got '" + serial +
                        "', expected '" + sg_->target_serial() + "'";
        return r;
    }
    auto v = sg_->check("adb shell " + cmd);
    if (v.type == VerdictType::DENY) {
        r.denied = true;
        r.deny_reason = v.reason;
        if (audit_) {
            AuditLog::Entry e;
            e.timestamp = AuditLog::now_iso8601();
            e.operation = "adb_shell";
            e.command = "adb shell " + cmd;
            e.target_serial = serial;
            e.customer_id = sg_->customer_id();
            e.exit_code = -1;
            e.result = "denied";
            e.details = v.reason;
            audit_->append(e);
        }
        return r;
    }
    if (v.type == VerdictType::CONSENT_REQUIRED) {
        r.denied = true;
        r.deny_reason = "CONSENT_REQUIRED (Phase 3.5): " + v.reason;
        return r;
    }
    r = run_adb_argv({"-s", serial, "shell", cmd});
    if (audit_) {
        AuditLog::Entry e;
        e.timestamp = AuditLog::now_iso8601();
        e.operation = "adb_shell";
        e.command = "adb shell " + cmd;
        e.target_serial = serial;
        e.customer_id = sg_->customer_id();
        e.exit_code = r.exit_code;
        e.result = r.ok ? "ok" : "error";
        e.details = r.stderr_data.substr(0, 200);
        audit_->append(e);
    }
    return r;
}

std::string AdbModule::getprop(const std::string& serial, const std::string& key) {
    auto r = shell(serial, "getprop " + key);
    if (!r.ok) return "";
    return trim(r.stdout_data);
}


AdbShellResult AdbModule::pull(const std::string& serial,
                                const std::string& remote,
                                const std::string& local) {
    AdbShellResult r;
    if (!sg_ || !sg_->is_customer_context_active()) {
        r.denied = true;
        r.deny_reason = "customer context not set";
        return r;
    }
    if (serial != sg_->target_serial()) {
        r.denied = true;
        r.deny_reason = "serial mismatch: got '" + serial +
                        "', expected '" + sg_->target_serial() + "'";
        return r;
    }
    auto v = sg_->check("adb pull " + remote);
    if (v.type == VerdictType::DENY) {
        r.denied = true;
        r.deny_reason = v.reason;
        if (audit_) {
            AuditLog::Entry e;
            e.timestamp = AuditLog::now_iso8601();
            e.operation = "adb_pull";
            e.command = "adb pull " + remote;
            e.target_serial = serial;
            e.customer_id = sg_->customer_id();
            e.exit_code = -1;
            e.result = "denied";
            e.details = v.reason;
            audit_->append(e);
        }
        return r;
    }
    if (v.type == VerdictType::CONSENT_REQUIRED) {
        r.denied = true;
        r.deny_reason = "CONSENT_REQUIRED: " + v.reason;
        return r;
    }
    r = run_adb_argv({"-s", serial, "pull", remote, local});
    if (audit_) {
        AuditLog::Entry e;
        e.timestamp = AuditLog::now_iso8601();
        e.operation = "adb_pull";
        e.command = "adb pull " + remote;
        e.target_serial = serial;
        e.customer_id = sg_->customer_id();
        e.exit_code = r.exit_code;
        e.result = r.ok ? "ok" : "error";
        e.details = r.stderr_data.substr(0, 200);
        audit_->append(e);
    }
    return r;
}

AdbShellResult AdbModule::push(const std::string& serial,
                                const std::string& local,
                                const std::string& remote) {
    AdbShellResult r;
    if (!sg_ || !sg_->is_customer_context_active()) {
        r.denied = true;
        r.deny_reason = "customer context not set";
        return r;
    }
    if (serial != sg_->target_serial()) {
        r.denied = true;
        r.deny_reason = "serial mismatch: got '" + serial +
                        "', expected '" + sg_->target_serial() + "'";
        return r;
    }
    auto v = sg_->check("adb push " + remote);
    if (v.type == VerdictType::DENY) {
        r.denied = true;
        r.deny_reason = v.reason;
        return r;
    }
    if (v.type == VerdictType::CONSENT_REQUIRED) {
        r.denied = true;
        r.deny_reason = "CONSENT_REQUIRED: " + v.reason;
        return r;
    }
    r = run_adb_argv({"-s", serial, "push", local, remote});
    if (audit_) {
        AuditLog::Entry e;
        e.timestamp = AuditLog::now_iso8601();
        e.operation = "adb_push";
        e.command = "adb push " + remote;
        e.target_serial = serial;
        e.customer_id = sg_->customer_id();
        e.exit_code = r.exit_code;
        e.result = r.ok ? "ok" : "error";
        e.details = r.stderr_data.substr(0, 200);
        audit_->append(e);
    }
    return r;
}

} // namespace amr
