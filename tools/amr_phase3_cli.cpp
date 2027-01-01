#include <amr/adb_module.hpp>
#include <amr/root_bridge.hpp>
#include <amr/safety_gate.hpp>
#include <amr/audit_log.hpp>

#include <cstdlib>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "Usage: " << argv[0] << " <customer_id> <target_serial>\n";
        return 2;
    }
    std::string customer_id = argv[1];
    std::string target_serial = argv[2];

    amr::RootBridge rb;
    amr::SafetyGate sg;

    const char* tmp = std::getenv("TMPDIR");
    std::string log_path = (tmp && tmp[0] ? std::string(tmp) : std::string("."))
                           + "/amr_phase3_audit.log";
    amr::AuditLog audit(log_path);

    sg.set_customer_context(customer_id, target_serial);
    amr::AdbModule adb(&rb, &sg, &audit);

    std::cout << "=== AMR Phase 3: ADB Read-Only ===\n";
    std::cout << "Customer: " << customer_id << "\n";
    std::cout << "Target:   " << target_serial << "\n";
    std::cout << "Audit:    " << log_path << "\n\n";

    if (!adb.ensure_server()) {
        std::cerr << "ERROR: adb server unavailable\n";
        return 1;
    }

    auto devs = adb.devices();
    std::cout << "Devices (" << devs.size() << "):\n";
    for (const auto& d : devs) {
        std::cout << "  " << d.serial << " " << d.state
                  << " model=" << d.model
                  << " device=" << d.device << "\n";
    }
    std::cout << "\n--- Read-Only Props ---\n";

    const char* props[] = {
        "ro.product.model",
        "ro.product.manufacturer",
        "ro.build.version.release",
        "ro.build.version.sdk",
        "ro.serialno",
        "ro.bootloader",
        "ro.product.device",
    };
    for (const char* key : props) {
        std::string v = adb.getprop(target_serial, key);
        std::cout << key << " = " << v << "\n";
    }
    return 0;
}
