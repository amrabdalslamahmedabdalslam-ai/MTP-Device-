#pragma once

#include <string>
#include <vector>
#include "root_bridge.hpp"
#include "safety_gate.hpp"
#include "audit_log.hpp"

namespace amr {

struct AdbDevice {
    std::string serial;
    std::string state;
    std::string product;
    std::string model;
    std::string device;
    std::string transport_id;
    std::string raw_line;
};

struct AdbShellResult {
    int exit_code = -1;
    std::string stdout_data;
    std::string stderr_data;
    bool ok = false;
    bool denied = false;
    std::string deny_reason;
};

class AdbModule {
public:
    AdbModule(RootBridge* rb, SafetyGate* sg, AuditLog* audit = nullptr);
    bool ensure_server();
    std::vector<AdbDevice> devices();
    AdbShellResult shell(const std::string& serial, const std::string& cmd);
    std::string getprop(const std::string& serial, const std::string& key);

    // Phase 6A.3: file transfer (requires consent_op registered in SafetyGate)
    AdbShellResult pull(const std::string& serial,
                        const std::string& remote,
                        const std::string& local);
    AdbShellResult push(const std::string& serial,
                        const std::string& local,
                        const std::string& remote);

private:
    RootBridge* rb_;
    SafetyGate* sg_;
    AuditLog* audit_;
};

} // namespace amr
