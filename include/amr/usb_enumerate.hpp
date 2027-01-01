#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include "root_bridge.hpp"

namespace amr {

struct UsbDevice {
    std::string sysfs_path;
    std::string busnum;
    std::string devnum;
    uint16_t vid = 0;
    uint16_t pid = 0;
    std::string product;
    std::string manufacturer;
    std::string serial;
    bool is_root_hub = false;
};

class UsbEnumerator {
public:
    explicit UsbEnumerator(RootBridge* rb = nullptr,
                           const std::string& sysfs_root = "/sys/bus/usb/devices");
    std::vector<UsbDevice> enumerate();
    static std::string vid_pid_hex(uint16_t vid, uint16_t pid);
private:
    RootBridge* rb_;
    std::string sysfs_root_;
    std::string read_attr(const std::string& path);
};

} // namespace amr
