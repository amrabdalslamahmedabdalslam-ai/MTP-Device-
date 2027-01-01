#include <amr/boot_mode_detect.hpp>
#include <iostream>
#include <string>

static int g_passed = 0, g_failed = 0;
#define CHECK(cond) do { \
    if (cond) { g_passed++; } \
    else { g_failed++; \
        std::cerr << "FAIL: " << #cond \
                  << " at " << __FILE__ << ":" << __LINE__ << "\n"; } \
} while (0)

static amr::UsbDevice mk(uint16_t vid, uint16_t pid) {
    amr::UsbDevice d;
    d.vid = vid;
    d.pid = pid;
    return d;
}

int main() {
    amr::BootModeDetector det;
    using BM = amr::BootMode;

    CHECK(det.detect(mk(0x04e8, 0x685d)).mode == BM::SAMSUNG_DOWNLOAD);
    CHECK(det.detect(mk(0x04e8, 0x685e)).mode == BM::SAMSUNG_DOWNLOAD);
    CHECK(det.detect(mk(0x04e8, 0x685b)).mode == BM::SAMSUNG_DOWNLOAD);
    CHECK(det.detect(mk(0x04e8, 0x6860)).mode == BM::SAMSUNG_MTP);
    CHECK(det.detect(mk(0x04e8, 0x6863)).mode == BM::SAMSUNG_MTP);
    CHECK(det.detect(mk(0x04e8, 0x6865)).mode == BM::SAMSUNG_MTP);
    CHECK(det.detect(mk(0x05c6, 0x9008)).mode == BM::QUALCOMM_EDL);
    CHECK(det.detect(mk(0x05c6, 0x9008)).confidence >= 0.9);
    CHECK(det.detect(mk(0x05c6, 0x9006)).mode == BM::QUALCOMM_DIAG);
    CHECK(det.detect(mk(0x0e8d, 0x0003)).mode == BM::MEDIATEK_BROM);
    CHECK(det.detect(mk(0x0e8d, 0x2000)).mode == BM::MEDIATEK_PRELOADER);
    CHECK(det.detect(mk(0x0e8d, 0x201c)).mode == BM::MTP);
    CHECK(det.detect(mk(0x1782, 0x4d00)).mode == BM::UNISOC_BROM);
    CHECK(det.detect(mk(0x1782, 0x5d01)).mode == BM::UNISOC_FDL);
    CHECK(det.detect(mk(0x18d1, 0xd00d)).mode == BM::FASTBOOT);
    CHECK(det.detect(mk(0x18d1, 0x4ee7)).mode == BM::MTP);
    CHECK(det.detect(mk(0x18d1, 0x4ee5)).mode == BM::PTP);
    CHECK(det.detect(mk(0x1d6b, 0x0001)).mode == BM::ROOT_HUB);
    CHECK(det.detect(mk(0x1d6b, 0x0002)).mode == BM::ROOT_HUB);
    CHECK(det.detect(mk(0x1d6b, 0x0003)).mode == BM::ROOT_HUB);
    CHECK(det.detect(mk(0x1234, 0x5678)).mode == BM::UNKNOWN);
    CHECK(det.detect(mk(0x1234, 0x5678)).confidence == 0.0);

    CHECK(std::string(amr::boot_mode_name(BM::SAMSUNG_DOWNLOAD)) == "SAMSUNG_DOWNLOAD");
    CHECK(std::string(amr::boot_mode_name(BM::QUALCOMM_EDL)) == "QUALCOMM_EDL");
    CHECK(std::string(amr::boot_mode_name(BM::UNKNOWN)) == "UNKNOWN");
    CHECK(std::string(amr::boot_mode_name(BM::ROOT_HUB)) == "ROOT_HUB");

    { amr::UsbDevice d; d.product = "Android Fastboot";
      CHECK(det.detect(d).mode == BM::FASTBOOT); }
    { amr::UsbDevice d; d.product = "USB 2.0 Root Hub";
      CHECK(det.detect(d).mode == BM::ROOT_HUB); }

    std::cout << "boot_mode_detect: passed=" << g_passed
              << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
