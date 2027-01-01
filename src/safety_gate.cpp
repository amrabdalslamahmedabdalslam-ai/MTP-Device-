#include <amr/safety_gate.hpp>
#include <algorithm>
#include <cctype>

namespace amr {

SafetyGate::SafetyGate() {
    denylist_ = {
        "fastboot -w", "fastboot erase", "fastboot format",
        "fastboot flashing unlock", "fastboot oem unlock",
        "recovery --wipe_data", "wipe_data", "erase_data",
        "pm clear", "adb shell rm -rf /data",
        "adb shell rm -rf /sdcard", "dd of=/dev/block/",
        "locksettings set-", "locksettings clear",
        "factory reset", "frp bypass",
        "adb shell am force-stop com.google.android.gms",
        "mtp-getfile", "mtp-sendfile", "mtp-sendtr",
        "mtp-delfile", "mtp-format", "mtp-reset", "mtp-emptyfolders",
    };
    consent_required_ = {
        "fastboot flash", "fastboot reboot",
        "adb install", "adb uninstall", "adb push", "adb pull",
        "adb reboot", "adb shell pm install", "adb shell am",
        "adb shell settings put", "adb shell content",
        "adb shell dumpsys battery set",
    };
    allowlist_ = {
        "id", "whoami", "uname", "getprop",
        "cat /proc/", "cat /sys/", "cat /data/misc/",
        "ls", "ps", "netstat", "ss",
        "ip addr", "ip route", "df", "free",
        "adb devices", "adb get-state",
        "adb shell getprop", "adb shell pm list",
        "adb shell dumpsys", "adb shell ls",
        "adb shell cat /proc/", "adb shell cat /sys/",
        "fastboot devices", "fastboot getvar",
        "fastboot oem device-info",
        "mtp-detect", "mtp-folders", "mtp-files", "mtp-tracks",
    };
}

void SafetyGate::set_customer_context(const std::string& customer_id,
                                       const std::string& target_serial) {
    if (customer_id.empty() || target_serial.empty()) return;
    customer_context_active_ = true;
    customer_id_ = customer_id;
    target_serial_ = target_serial;
}

void SafetyGate::clear_customer_context() {
    customer_context_active_ = false;
    customer_id_.clear();
    target_serial_.clear();
}

void SafetyGate::add_consent_op(const std::string& op_pattern) {
    if (op_pattern.empty()) return;
    consent_ops_.push_back(to_lower(op_pattern));
}

void SafetyGate::clear_consent_ops() {
    consent_ops_.clear();
}

bool SafetyGate::has_consent_op(const std::string& cmd) const {
    std::string lower = to_lower(cmd);
    for (const auto& pat : consent_ops_) {
        if (matches(lower, pat)) return true;
    }
    return false;
}

SafetyGate::Verdict SafetyGate::check(const std::string& cmd) {
    std::string lower = to_lower(cmd);
    Verdict v;
    v.customer_mode = customer_context_active_;
    v.customer_id = customer_id_;
    v.target_serial = target_serial_;

    // 1) DENY - always rejected (never bypassed by consent)
    for (const auto& pat : denylist_) {
        if (matches(lower, pat)) {
            v.type = VerdictType::DENY;
            v.reason = "DENIED: '" + pat + "'";
            return v;
        }
    }

    // 2) Explicit consent ops → ALLOW
    for (const auto& pat : consent_ops_) {
        if (matches(lower, pat)) {
            v.type = VerdictType::ALLOW;
            v.reason = "ALLOWED_BY_CONSENT: '" + pat + "'";
            return v;
        }
    }

    // 3) Consent-required patterns
    for (const auto& pat : consent_required_) {
        if (matches(lower, pat)) {
            v.type = VerdictType::CONSENT_REQUIRED;
            v.reason = "CONSENT_REQUIRED: '" + pat + "'";
            return v;
        }
    }

    // 4) Allowlist (read-only)
    for (const auto& pat : allowlist_) {
        if (matches(lower, pat)) {
            v.type = VerdictType::ALLOW;
            v.reason = "ALLOWED: '" + pat + "'";
            return v;
        }
    }

    // 5) Default: conservative
    v.type = VerdictType::CONSENT_REQUIRED;
    v.reason = "CONSENT_REQUIRED: no allowlist match";
    return v;
}

bool SafetyGate::matches(const std::string& lower_cmd,
                         const std::string& pattern) {
    if (pattern.empty()) return false;
    if (pattern.back() == '/' || pattern.find(' ') != std::string::npos)
        return lower_cmd.find(pattern) != std::string::npos;
    size_t pos = 0;
    while ((pos = lower_cmd.find(pattern, pos)) != std::string::npos) {
        bool left_ok = (pos == 0) ||
            !std::isalnum(static_cast<unsigned char>(lower_cmd[pos - 1]));
        size_t end = pos + pattern.size();
        bool right_ok = (end == lower_cmd.size()) ||
            !std::isalnum(static_cast<unsigned char>(lower_cmd[end]));
        if (left_ok && right_ok) return true;
        pos = end;
    }
    return false;
}

std::string SafetyGate::to_lower(const std::string& s) {
    std::string out = s;
    std::transform(out.begin(), out.end(), out.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

} // namespace amr
