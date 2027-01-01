#include <amr/audit_log.hpp>

#include <chrono>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace amr {

AuditLog::AuditLog(const std::string& path) : path_(path) {}

bool AuditLog::append(const Entry& e) {
    std::ofstream f(path_, std::ios::app);
    if (!f) return false;
    f << to_json_line(e) << "\n";
    return f.good();
}

std::string AuditLog::to_json_line(const Entry& e) {
    std::ostringstream oss;
    oss << "{"
        << "\"timestamp\":\"" << escape_json(e.timestamp) << "\","
        << "\"operation\":\"" << escape_json(e.operation) << "\","
        << "\"command\":\"" << escape_json(e.command) << "\","
        << "\"target_serial\":\"" << escape_json(e.target_serial) << "\","
        << "\"customer_id\":\"" << escape_json(e.customer_id) << "\","
        << "\"exit_code\":" << e.exit_code << ","
        << "\"result\":\"" << escape_json(e.result) << "\","
        << "\"details\":\"" << escape_json(e.details) << "\""
        << "}";
    return oss.str();
}

std::string AuditLog::escape_json(const std::string& s) {
    std::ostringstream oss;
    for (char c : s) {
        switch (c) {
            case '"':  oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\n': oss << "\\n";  break;
            case '\r': oss << "\\r";  break;
            case '\t': oss << "\\t";  break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    oss << "\\u" << std::hex << std::setw(4)
                        << std::setfill('0') << static_cast<int>(c);
                } else {
                    oss << c;
                }
        }
    }
    return oss.str();
}

std::string AuditLog::now_iso8601() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm_val{};
    ::gmtime_r(&t, &tm_val);
    std::ostringstream oss;
    oss << std::put_time(&tm_val, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

} // namespace amr
