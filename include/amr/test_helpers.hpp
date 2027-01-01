#pragma once
#include "root_bridge.hpp"
#include "usb_enumerate.hpp"
#include <iostream>
#include <string>

namespace amr {
namespace test {

// Returns true if a USB device with matching serial is connected.
// Works on host (Termux): tries direct opendir, falls back to su -c.
// Works on CI (GitHub Actions): returns false (no device, no root) -> caller
// should print SKIP and return 77.
inline bool target_present(const std::string& serial) {
    RootBridge rb;
    UsbEnumerator ue(&rb);
    auto devs = ue.enumerate();
    for (const auto& d : devs) {
        if (d.serial == serial) return true;
    }
    return false;
}

// Returns true if target is available; otherwise prints SKIP and returns false.
inline bool require_target(const std::string& serial, const char* test_name) {
    if (!target_present(serial)) {
        std::cout << "SKIP: " << test_name << " requires device '"
                  << serial << "' which is not connected.\n";
        return false;
    }
    return true;
}

} // namespace test
} // namespace amr
