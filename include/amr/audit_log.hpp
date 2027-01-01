#pragma once

#include <string>

namespace amr {

class AuditLog {
public:
    struct Entry {
        std::string timestamp;
        std::string operation;
        std::string command;
        std::string target_serial;
        std::string customer_id;
        int exit_code = 0;
        std::string result;
        std::string details;
    };

    explicit AuditLog(const std::string& path);

    bool append(const Entry& entry);

    static std::string now_iso8601();
    static std::string to_json_line(const Entry& entry);

private:
    std::string path_;

    static std::string escape_json(const std::string& s);
};

} // namespace amr
