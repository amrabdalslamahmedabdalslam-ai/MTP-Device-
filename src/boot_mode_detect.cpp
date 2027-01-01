#include <amr/boot_mode_detect.hpp>

namespace amr {

struct VidPidEntry {
    uint16_t vid; uint16_t pid;
    BootMode mode; double confidence; const char* note;
};

static const VidPidEntry kTable[] = {
    {0x04e8, 0x685d, BootMode::SAMSUNG_DOWNLOAD, 0.95, "Samsung Download 685d"},
    {0x04e8, 0x685e, BootMode::SAMSUNG_DOWNLOAD, 0.95, "Samsung Download 685e"},
    {0x04e8, 0x685b, BootMode::SAMSUNG_DOWNLOAD, 0.90, "Samsung Download 685b"},
    {0x04e8, 0x6860, BootMode::SAMSUNG_MTP, 0.85, "Samsung MTP/ADB"},
    {0x04e8, 0x6863, BootMode::SAMSUNG_MTP, 0.85, "Samsung MTP"},
    {0x04e8, 0x6865, BootMode::SAMSUNG_MTP, 0.85, "Samsung MTP"},
    {0x05c6, 0x9008, BootMode::QUALCOMM_EDL, 0.99, "Qualcomm EDL 9008"},
    {0x05c6, 0x9006, BootMode::QUALCOMM_DIAG, 0.90, "Qualcomm Diag"},
    {0x05c6, 0x901d, BootMode::QUALCOMM_DIAG, 0.90, "Qualcomm Diag alt"},
    {0x0e8d, 0x0003, BootMode::MEDIATEK_BROM, 0.98, "MediaTek BROM"},
    {0x0e8d, 0x2000, BootMode::MEDIATEK_PRELOADER, 0.90, "MediaTek Preloader"},
    {0x0e8d, 0x201c, BootMode::MTP, 0.80, "MediaTek MTP"},
    {0x0e8d, 0x201d, BootMode::MTP, 0.80, "MediaTek MTP+ADB"},
    {0x1782, 0x4d00, BootMode::UNISOC_BROM, 0.90, "Unisoc BROM"},
    {0x1782, 0x5d01, BootMode::UNISOC_FDL, 0.85, "Unisoc FDL"},
    {0x1782, 0x4d01, BootMode::UNISOC_FDL, 0.85, "Unisoc FDL alt"},
    {0x18d1, 0xd00d, BootMode::FASTBOOT, 0.95, "AOSP Fastboot"},
    {0x18d1, 0x4ee7, BootMode::MTP, 0.80, "AOSP MTP+ADB"},
    {0x18d1, 0x4ee1, BootMode::MTP, 0.80, "AOSP MTP"},
    {0x18d1, 0x4ee2, BootMode::MTP, 0.80, "AOSP MTP+ADB alt"},
    {0x18d1, 0x4ee5, BootMode::PTP, 0.80, "AOSP PTP"},
    {0x18d1, 0x4ee6, BootMode::PTP, 0.80, "AOSP PTP+ADB"},
    {0x1d6b, 0x0001, BootMode::ROOT_HUB, 1.00, "USB 1.1 root hub"},
    {0x1d6b, 0x0002, BootMode::ROOT_HUB, 1.00, "USB 2.0 root hub"},
    {0x1d6b, 0x0003, BootMode::ROOT_HUB, 1.00, "USB 3.0 root hub"},
};

const char* boot_mode_name(BootMode m) {
    switch (m) {
        case BootMode::UNKNOWN: return "UNKNOWN";
        case BootMode::ADB: return "ADB";
        case BootMode::FASTBOOT: return "FASTBOOT";
        case BootMode::SAMSUNG_MTP: return "SAMSUNG_MTP";
        case BootMode::SAMSUNG_DOWNLOAD: return "SAMSUNG_DOWNLOAD";
        case BootMode::SAMSUNG_ADB: return "SAMSUNG_ADB";
        case BootMode::QUALCOMM_EDL: return "QUALCOMM_EDL";
        case BootMode::QUALCOMM_DIAG: return "QUALCOMM_DIAG";
        case BootMode::MEDIATEK_BROM: return "MEDIATEK_BROM";
        case BootMode::MEDIATEK_PRELOADER: return "MEDIATEK_PRELOADER";
        case BootMode::UNISOC_BROM: return "UNISOC_BROM";
        case BootMode::UNISOC_FDL: return "UNISOC_FDL";
        case BootMode::MTP: return "MTP";
        case BootMode::PTP: return "PTP";
        case BootMode::MASS_STORAGE: return "MASS_STORAGE";
        case BootMode::HID: return "HID";
        case BootMode::ROOT_HUB: return "ROOT_HUB";
    }
    return "INVALID";
}

BootModeResult BootModeDetector::detect(const UsbDevice& dev) {
    for (const auto& e : kTable) {
        if (e.vid == dev.vid && e.pid == dev.pid) {
            BootModeResult r;
            r.mode = e.mode;
            r.confidence = e.confidence;
            r.evidence = e.note;
            return r;
        }
    }
    if (dev.product.find("Fastboot") != std::string::npos)
        return {BootMode::FASTBOOT, 0.90, "product contains 'Fastboot'"};
    if (dev.product.find("Root Hub") != std::string::npos)
        return {BootMode::ROOT_HUB, 0.95, "product contains 'Root Hub'"};
    return {BootMode::UNKNOWN, 0.0, "no match"};
}

} // namespace amr
