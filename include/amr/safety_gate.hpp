#pragma once
#include <string>
#include <vector>

namespace amr {

enum class VerdictType { ALLOW, DENY, CONSENT_REQUIRED };

class SafetyGate {
public:
    struct Verdict {
        VerdictType type = VerdictType::CONSENT_REQUIRED;
        std::string reason;
        bool customer_mode = false;
        std::string customer_id;
        std::string target_serial;
    };

    SafetyGate();
    Verdict check(const std::string& cmd);

    void set_customer_context(const std::string& customer_id,
                              const std::string& target_serial);
    void clear_customer_context();
    bool is_customer_context_active() const { return customer_context_active_; }
    const std::string& customer_id() const { return customer_id_; }
    const std::string& target_serial() const { return target_serial_; }

    // Phase 6A.3: consent-based authorization.
    // Patterns registered here match commands that would otherwise
    // return CONSENT_REQUIRED and upgrade them to ALLOW.
    // DENY is never bypassed.
    void add_consent_op(const std::string& op_pattern);
    void clear_consent_ops();
    bool has_consent_op(const std::string& cmd) const;

private:
    std::vector<std::string> denylist_;
    std::vector<std::string> allowlist_;
    std::vector<std::string> consent_required_;
    std::vector<std::string> consent_ops_;
    bool customer_context_active_ = false;
    std::string customer_id_;
    std::string target_serial_;

    static bool matches(const std::string& lower_cmd,
                        const std::string& pattern);
    static std::string to_lower(const std::string& s);
};

} // namespace amr
