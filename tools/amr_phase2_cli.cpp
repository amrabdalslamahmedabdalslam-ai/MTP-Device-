#include <amr/root_bridge.hpp>
#include <amr/usb_enumerate.hpp>
#include <amr/boot_mode_detect.hpp>

#include <iomanip>
#include <iostream>

int main() {
    amr::RootBridge rb;
    amr::UsbEnumerator ue(&rb);
    amr::BootModeDetector det;

    std::cout << "=== AMR Phase 2: USB Enumeration ===\n\n";
    auto devices = ue.enumerate();
    std::cout << "Found " << devices.size() << " USB device(s):\n\n";

    for (const auto& d : devices) {
        std::cout << "Path:         " << d.sysfs_path << "\n";
        std::cout << "VID:PID:      "
                  << amr::UsbEnumerator::vid_pid_hex(d.vid, d.pid) << "\n";
        std::cout << "Bus:Dev:      " << d.busnum << ":" << d.devnum << "\n";
        std::cout << "Product:      " << d.product << "\n";
        std::cout << "Manufacturer: " << d.manufacturer << "\n";
        std::cout << "Serial:       " << d.serial << "\n";
        std::cout << "Root Hub:     " << (d.is_root_hub ? "yes" : "no") << "\n";

        auto mode = det.detect(d);
        std::cout << "Detected:     " << amr::boot_mode_name(mode.mode)
                  << " (confidence=" << std::fixed << std::setprecision(2)
                  << mode.confidence << ")\n";
        std::cout << "Evidence:     " << mode.evidence << "\n";
        std::cout << "---\n";
    }
    return 0;
}
