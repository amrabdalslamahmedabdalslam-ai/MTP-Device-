#include <amr/safety_gate.hpp>
#include <iostream>

static int g_passed = 0, g_failed = 0;
#define CHECK(cond) do { \
    if (cond) { g_passed++; } \
    else { g_failed++; \
        std::cerr << "FAIL: " << #cond \
                  << " at " << __FILE__ << ":" << __LINE__ << "\n"; } \
} while (0)

int main() {
    amr::SafetyGate sg;
    using VT = amr::VerdictType;

    CHECK(sg.check("fastboot -w").type == VT::DENY);
    CHECK(sg.check("adb shell rm -rf /data").type == VT::DENY);
    CHECK(sg.check("fastboot erase userdata").type == VT::DENY);
    CHECK(sg.check("locksettings clear").type == VT::DENY);
    CHECK(sg.check("fastboot format userdata").type == VT::DENY);
    CHECK(sg.check("dd of=/dev/block/mmcblk0").type == VT::DENY);
    CHECK(sg.check("adb shell pm clear com.android.settings").type == VT::DENY);
    CHECK(sg.check("factory reset").type == VT::DENY);
    CHECK(sg.check("frp bypass").type == VT::DENY);

    CHECK(sg.check("id").type == VT::ALLOW);
    CHECK(sg.check("whoami").type == VT::ALLOW);
    CHECK(sg.check("getprop ro.product.model").type == VT::ALLOW);
    CHECK(sg.check("cat /proc/cpuinfo").type == VT::ALLOW);
    CHECK(sg.check("ls /system").type == VT::ALLOW);
    CHECK(sg.check("ps aux").type == VT::ALLOW);
    CHECK(sg.check("adb devices").type == VT::ALLOW);
    CHECK(sg.check("adb shell getprop ro.product.model").type == VT::ALLOW);
    CHECK(sg.check("fastboot getvar all").type == VT::ALLOW);
    CHECK(sg.check("fastboot devices").type == VT::ALLOW);

    CHECK(sg.check("android").type != VT::ALLOW);

    CHECK(sg.check("fastboot flash boot boot.img").type == VT::CONSENT_REQUIRED);
    CHECK(sg.check("adb install app.apk").type == VT::CONSENT_REQUIRED);
    CHECK(sg.check("adb push file.txt /sdcard/").type == VT::CONSENT_REQUIRED);
    CHECK(sg.check("something unknown").type == VT::CONSENT_REQUIRED);

    // Customer context
    {
        amr::SafetyGate sg2;
        CHECK(!sg2.is_customer_context_active());
        CHECK(sg2.customer_id().empty());
        CHECK(sg2.target_serial().empty());

        sg2.set_customer_context("CUST001", "R9KWB02EEGL");
        CHECK(sg2.is_customer_context_active());
        CHECK(sg2.customer_id() == "CUST001");
        CHECK(sg2.target_serial() == "R9KWB02EEGL");

        auto v = sg2.check("fastboot -w");
        CHECK(v.type == VT::DENY);
        CHECK(v.customer_mode);
        CHECK(v.customer_id == "CUST001");
        CHECK(v.target_serial == "R9KWB02EEGL");

        auto v2 = sg2.check("adb shell rm -rf /data");
        CHECK(v2.type == VT::DENY);
        CHECK(v2.customer_mode);

        auto v3 = sg2.check("getprop ro.product.model");
        CHECK(v3.type == VT::ALLOW);
        CHECK(v3.customer_mode);

        amr::SafetyGate sg3;
        sg3.set_customer_context("", "SERIAL");
        CHECK(!sg3.is_customer_context_active());
        sg3.set_customer_context("CID", "");
        CHECK(!sg3.is_customer_context_active());

        sg2.clear_customer_context();
        CHECK(!sg2.is_customer_context_active());
        CHECK(sg2.customer_id().empty());
    }

    std::cout << "safety_gate: passed=" << g_passed
              << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
