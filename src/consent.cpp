#include <amr/consent.hpp>
#include <amr/crypto.hpp>

#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>
#include <vector>

namespace amr {

namespace {

std::string trim(const std::string& s) {
    std::string out = s;
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' ||
                            out.back() == ' ' || out.back() == '\t'))
        out.pop_back();
    size_t i = 0;
    while (i < out.size() && (out[i] == ' ' || out[i] == '\t')) i++;
    if (i > 0) out.erase(0, i);
    return out;
}

bool mkdirs(const std::string& path) {
    std::string cur;
    for (size_t i = 0; i < path.size(); i++) {
        cur += path[i];
        if (path[i] == '/' && cur.size() > 1) {
            ::mkdir(cur.c_str(), 0755);
        }
    }
    if (!path.empty()) ::mkdir(path.c_str(), 0755);
    return true;
}

} // namespace

std::string ConsentManager::generate_uuid_v4() {
    std::vector<uint8_t> b;
    if (!Crypto::random_bytes(16, b)) return "";
    b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
    b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);
    char buf[37];
    std::snprintf(buf, sizeof(buf),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return std::string(buf);
}

std::string ConsentManager::iso8601_now() {
    return iso8601_add_hours(0);
}

std::string ConsentManager::iso8601_add_hours(int hours) {
    std::time_t now = std::time(nullptr);
    std::time_t target = now + static_cast<std::time_t>(hours) * 3600;
    std::tm tm_val{};
    ::gmtime_r(&target, &tm_val);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_val);
    return std::string(buf);
}

ConsentManager::ConsentManager(const std::string& sessions_root)
    : root_(sessions_root) {}

std::string ConsentManager::consent_path(const std::string& consent_id) const {
    return root_ + "/" + consent_id + "/consent.txt";
}

bool ConsentManager::has_forbidden_chars(const std::string& s) {
    for (char c : s) {
        if (c == '\n' || c == '\r') return true;
    }
    return false;
}

bool ConsentManager::write_record(const std::string& path,
                                   const ConsentRecord& r) {
    std::ofstream f(path);
    if (!f) return false;
    f << "# AMR Consent v1\n";
    f << "consent_id=" << r.consent_id << "\n";
    f << "customer_id=" << r.customer_id << "\n";
    f << "target_serial=" << r.target_serial << "\n";
    f << "operation=" << r.operation << "\n";
    for (const auto& s : r.scope) f << "scope=" << s << "\n";
    f << "created_at=" << r.created_at << "\n";
    f << "expires_at=" << r.expires_at << "\n";
    f << "operator=" << r.operator_name << "\n";
    f << "witness=" << r.witness << "\n";
    f << "verbal_or_written=" << r.verbal_or_written << "\n";
    f << "revoked=" << (r.revoked ? "true" : "false") << "\n";
    f << "revoked_at=" << r.revoked_at << "\n";
    f << "revoked_reason=" << r.revoked_reason << "\n";
    return f.good();
}

bool ConsentManager::parse_record(const std::string& content,
                                   ConsentRecord& out) {
    out = ConsentRecord{};
    std::istringstream iss(content);
    std::string line;
    bool has_id = false, has_customer = false, has_serial = false, has_op = false;
    bool has_created = false, has_expires = false;
    while (std::getline(iss, line)) {
        if (line.empty() || line[0] == '#') continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = trim(line.substr(0, eq));
        std::string v = trim(line.substr(eq + 1));
        if (k == "consent_id") { out.consent_id = v; has_id = true; }
        else if (k == "customer_id") { out.customer_id = v; has_customer = true; }
        else if (k == "target_serial") { out.target_serial = v; has_serial = true; }
        else if (k == "operation") { out.operation = v; has_op = true; }
        else if (k == "scope") out.scope.push_back(v);
        else if (k == "created_at") { out.created_at = v; has_created = true; }
        else if (k == "expires_at") { out.expires_at = v; has_expires = true; }
        else if (k == "operator") out.operator_name = v;
        else if (k == "witness") out.witness = v;
        else if (k == "verbal_or_written") out.verbal_or_written = v;
        else if (k == "revoked") out.revoked = (v == "true");
        else if (k == "revoked_at") out.revoked_at = v;
        else if (k == "revoked_reason") out.revoked_reason = v;
    }
    return has_id && has_customer && has_serial && has_op &&
           has_created && has_expires;
}

std::string ConsentManager::create_consent(ConsentRecord record) {
    if (record.customer_id.empty()) return "";
    if (record.target_serial.empty()) return "";
    if (record.operation.empty()) return "";
    if (record.scope.empty()) return "";
    if (record.expires_at.empty()) return "";

    if (has_forbidden_chars(record.customer_id)) return "";
    if (has_forbidden_chars(record.target_serial)) return "";
    if (has_forbidden_chars(record.operation)) return "";
    if (has_forbidden_chars(record.operator_name)) return "";
    if (has_forbidden_chars(record.witness)) return "";
    for (const auto& s : record.scope) {
        if (has_forbidden_chars(s)) return "";
    }

    if (record.consent_id.empty()) {
        record.consent_id = generate_uuid_v4();
        if (record.consent_id.empty()) return "";
    }
    if (record.created_at.empty()) {
        record.created_at = iso8601_now();
    }
    if (record.expires_at <= record.created_at) return "";

    std::string session_dir = root_ + "/" + record.consent_id;
    mkdirs(session_dir);

    std::string path = consent_path(record.consent_id);
    if (!write_record(path, record)) return "";
    return record.consent_id;
}

bool ConsentManager::load_consent(const std::string& consent_id,
                                   ConsentRecord& out) const {
    if (consent_id.empty()) return false;
    std::ifstream f(consent_path(consent_id));
    if (!f) return false;
    std::stringstream ss;
    ss << f.rdbuf();
    return parse_record(ss.str(), out);
}

std::vector<ConsentRecord> ConsentManager::list_consents() const {
    std::vector<ConsentRecord> out;
    DIR* d = ::opendir(root_.c_str());
    if (!d) return out;
    struct dirent* e;
    while ((e = ::readdir(d)) != nullptr) {
        if (e->d_name[0] == '.') continue;
        ConsentRecord rec;
        if (load_consent(e->d_name, rec)) {
            out.push_back(rec);
        }
    }
    ::closedir(d);
    return out;
}

bool ConsentManager::revoke_consent(const std::string& consent_id,
                                     const std::string& reason) {
    ConsentRecord rec;
    if (!load_consent(consent_id, rec)) return false;
    if (rec.revoked) return true;
    rec.revoked = true;
    rec.revoked_at = iso8601_now();
    rec.revoked_reason = reason;
    return write_record(consent_path(consent_id), rec);
}

bool ConsentManager::is_valid(const std::string& consent_id) const {
    ConsentRecord rec;
    if (!load_consent(consent_id, rec)) return false;
    if (rec.revoked) return false;
    std::string now = iso8601_now();
    if (rec.expires_at <= now) return false;
    return true;
}

} // namespace amr
