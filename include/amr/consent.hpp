#pragma once
#include <string>
#include <vector>

namespace amr {

struct ConsentRecord {
    std::string consent_id;
    std::string customer_id;
    std::string target_serial;
    std::string operation;
    std::vector<std::string> scope;
    std::string created_at;
    std::string expires_at;
    std::string operator_name;
    std::string witness;
    std::string verbal_or_written;
    bool revoked = false;
    std::string revoked_at;
    std::string revoked_reason;
};

class ConsentManager {
public:
    explicit ConsentManager(const std::string& sessions_root);

    // Create consent file. Returns consent_id (empty on error).
    // Required: customer_id, target_serial, operation, scope (>=1), expires_at
    // Auto-filled if empty: consent_id, created_at
    std::string create_consent(ConsentRecord record);

    bool load_consent(const std::string& consent_id, ConsentRecord& out) const;
    std::vector<ConsentRecord> list_consents() const;
    bool revoke_consent(const std::string& consent_id,
                        const std::string& reason);
    bool is_valid(const std::string& consent_id) const;

    std::string consent_path(const std::string& consent_id) const;
    const std::string& root() const { return root_; }

    static std::string generate_uuid_v4();
    static std::string iso8601_now();
    static std::string iso8601_add_hours(int hours);

private:
    std::string root_;
    static bool write_record(const std::string& path, const ConsentRecord& r);
    static bool parse_record(const std::string& content, ConsentRecord& out);
    static bool has_forbidden_chars(const std::string& s);
};

} // namespace amr
