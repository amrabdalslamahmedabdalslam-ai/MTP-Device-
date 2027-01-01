#pragma once

#include <string>
#include "usb_enumerate.hpp"

namespace amr {

enum class BootMode {
    UNKNOWN, ADB, FASTBOOT,
    SAMSUNG_MTP, SAMSUNG_DOWNLOAD, SAMSUNG_ADB,
    QUALCOMM_EDL, QUALCOMM_DIAG,
    MEDIATEK_BROM, MEDIATEK_PRELOADER,
    UNISOC_BROM, UNISOC_FDL,
    MTP, PTP, MASS_STORAGE, HID, ROOT_HUB,
};

struct BootModeResult {
    BootMode mode = BootMode::UNKNOWN;
    double confidence = 0.0;
    std::string evidence;
};

const char* boot_mode_name(BootMode m);

class BootModeDetector {
public:
    BootModeResult detect(const UsbDevice& dev);
};

} // namespace amr
