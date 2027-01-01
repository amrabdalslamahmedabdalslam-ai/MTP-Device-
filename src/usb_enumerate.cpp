#include <amr/usb_enumerate.hpp>

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace amr {

UsbEnumerator::UsbEnumerator(RootBridge* rb, const std::string& sysfs_root)
    : rb_(rb), sysfs_root_(sysfs_root) {}

std::string UsbEnumerator::read_attr(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "r");
    if (f) {
        char buf[512];
        std::string result;
        while (std::fgets(buf, sizeof(buf), f)) result += buf;
        std::fclose(f);
        while (!result.empty() &&
               (result.back() == '\n' || result.back() == '\r'))
            result.pop_back();
        return result;
    }
    if (rb_) {
        auto r = rb_->exec_root("cat '" + path + "'");
        if (r.ok) {
            std::string s = r.stdout_data;
            while (!s.empty() &&
                   (s.back() == '\n' || s.back() == '\r'))
                s.pop_back();
            return s;
        }
    }
    return "";
}

static uint16_t parse_hex_u16(const std::string& s) {
    if (s.empty()) return 0;
    char* end = nullptr;
    unsigned long v = std::strtoul(s.c_str(), &end, 16);
    if (end == s.c_str()) return 0;
    if (v > 0xffffUL) return 0;
    return static_cast<uint16_t>(v);
}

std::vector<UsbDevice> UsbEnumerator::enumerate() {
    std::vector<UsbDevice> out;
    std::vector<std::string> entries;

    // Try direct opendir first
    DIR* d = ::opendir(sysfs_root_.c_str());
    if (d) {
        struct dirent* e;
        while ((e = ::readdir(d)) != nullptr) {
            if (e->d_name[0] == '.') continue;
            entries.push_back(e->d_name);
        }
        ::closedir(d);
    } else if (rb_) {
        // Fallback: sysfs may be root-only. Use su -c 'ls -1'.
        auto r = rb_->exec_root("ls -1 '" + sysfs_root_ + "'");
        if (r.ok) {
            const std::string& s = r.stdout_data;
            size_t pos = 0;
            while (pos < s.size()) {
                size_t nl = s.find('\n', pos);
                if (nl == std::string::npos) nl = s.size();
                std::string line = s.substr(pos, nl - pos);
                while (!line.empty() &&
                       (line.back() == '\r' || line.back() == ' '))
                    line.pop_back();
                if (!line.empty() && line[0] != '.') {
                    entries.push_back(line);
                }
                pos = nl + 1;
            }
        }
    }

    for (const auto& entry : entries) {
        std::string base = sysfs_root_ + "/" + entry;
        std::string idv = read_attr(base + "/idVendor");
        if (idv.empty()) continue;  // not a USB device node (interface/root)

        UsbDevice dev;
        dev.sysfs_path = base;
        dev.busnum = read_attr(base + "/busnum");
        dev.devnum = read_attr(base + "/devnum");
        dev.vid = parse_hex_u16(idv);
        dev.pid = parse_hex_u16(read_attr(base + "/idProduct"));
        dev.product = read_attr(base + "/product");
        dev.manufacturer = read_attr(base + "/manufacturer");
        dev.serial = read_attr(base + "/serial");
        dev.is_root_hub = (dev.vid == 0x1d6b);
        out.push_back(dev);
    }
    return out;
}

std::string UsbEnumerator::vid_pid_hex(uint16_t vid, uint16_t pid) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%04x:%04x",
                  static_cast<unsigned>(vid), static_cast<unsigned>(pid));
    return std::string(buf);
}

} // namespace amr
