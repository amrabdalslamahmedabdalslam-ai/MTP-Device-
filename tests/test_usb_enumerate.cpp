#include <amr/usb_enumerate.hpp>
#include <iostream>

static int g_passed = 0, g_failed = 0;
#define CHECK(cond) do { \
    if (cond) { g_passed++; } \
    else { g_failed++; \
        std::cerr << "FAIL: " << #cond \
                  << " at " << __FILE__ << ":" << __LINE__ << "\n"; } \
} while (0)

int main() {
    amr::RootBridge rb;
    amr::UsbEnumerator ue(&rb);
    auto devices = ue.enumerate();

    std::cout << "USB devices: " << devices.size() << "\n";
    for (const auto& d : devices) {
        std::cout << "  " << d.sysfs_path
                  << " " << amr::UsbEnumerator::vid_pid_hex(d.vid, d.pid)
                  << " '" << d.product << "'"
                  << (d.is_root_hub ? " [ROOT_HUB]" : "") << "\n";
    }

    CHECK(amr::UsbEnumerator::vid_pid_hex(0x04e8, 0x6860) == "04e8:6860");
    CHECK(amr::UsbEnumerator::vid_pid_hex(0x05c6, 0x9008) == "05c6:9008");
    CHECK(amr::UsbEnumerator::vid_pid_hex(0x0000, 0x0000) == "0000:0000");
    CHECK(amr::UsbEnumerator::vid_pid_hex(0xffff, 0xffff) == "ffff:ffff");

    for (const auto& d : devices) {
        CHECK(!d.sysfs_path.empty());
        CHECK(d.vid != 0);
    }

    // STRICT: must find at least the root hub
    CHECK(devices.size() >= 1);

    int root_hubs = 0;
    for (const auto& d : devices) if (d.is_root_hub) root_hubs++;
    std::cout << "Root hubs: " << root_hubs << "\n";
    CHECK(root_hubs >= 1);

    std::cout << "usb_enumerate: passed=" << g_passed
              << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
