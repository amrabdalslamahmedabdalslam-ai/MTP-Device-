#include <amr/mtp_module.hpp>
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
                           + "/amr_phase5_audit.log";
    amr::AuditLog audit(log_path);
    amr::MtpModule mtp(&rb, &sg, &audit);

    std::cout << "=== AMR Phase 5A: MTP Read-Only ===\n";
    std::cout << "Customer: " << customer_id << "\n";
    std::cout << "Target:   " << target_serial << "\n";
    std::cout << "Audit:    " << log_path << "\n\n";

    amr::MtpDevice dev;
    if (!mtp.detect(dev)) {
        std::cerr << "ERROR: no MTP device detected\n";
        return 1;
    }
    std::cout << "Detected device:\n";
    std::cout << "  Vendor:  " << dev.vendor << "\n";
    std::cout << "  Product: " << dev.product << "\n";
    std::cout << "  VID:PID: " << dev.vid << ":" << dev.pid << "\n\n";

    auto folders = mtp.list_folders();
    int top_level = 0;
    for (const auto& f : folders) if (f.depth == 0) top_level++;
    std::cout << "Folders (metadata only):\n";
    std::cout << "  Total:          " << folders.size() << "\n";
    std::cout << "  Top-level:      " << top_level << "\n\n";

    auto summary = mtp.list_files_summary(3, 50);
    std::cout << "Files summary (capped at 50):\n";
    std::cout << "  parsed_ok:      " << (summary.parsed_ok ? "yes" : "no") << "\n";
    std::cout << "  total_files:    " << summary.total_files << "\n";
    std::cout << "  total_bytes:    " << summary.total_bytes << "\n";
    std::cout << "  capped:         " << (summary.capped ? "yes" : "no") << "\n";
    std::cout << "  sample_count:   " << summary.sample.size() << "\n";
    std::cout << "  MTP serial:     " << summary.mtp_serial << "\n\n";

    std::cout << "File operations (Phase 5A - all DENY):\n";
    sg.clear_customer_context();
    {
        auto r = mtp.getfile(1, "/tmp/dummy.jpg");
        std::cout << "  getfile (no context):   "
                  << (r.denied ? "DENIED" : "ALLOWED")
                  << " - " << r.deny_reason << "\n";
    }
    sg.set_customer_context(customer_id, target_serial);
    {
        auto r = mtp.getfile(1, "/tmp/dummy.jpg");
        std::cout << "  getfile (with context): "
                  << (r.denied ? "DENIED" : "ALLOWED")
                  << " - " << r.deny_reason << "\n";
    }
    {
        auto r = mtp.delfile(1);
        std::cout << "  delfile:                "
                  << (r.denied ? "DENIED" : "ALLOWED")
                  << " - " << r.deny_reason << "\n";
    }
    {
        auto r = mtp.sendfile("/tmp/dummy.jpg", 0);
        std::cout << "  sendfile:               "
                  << (r.denied ? "DENIED" : "ALLOWED")
                  << " - " << r.deny_reason << "\n";
    }

    return 0;
}
