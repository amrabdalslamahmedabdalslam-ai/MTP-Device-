#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "root_bridge.hpp"
#include "safety_gate.hpp"
#include "audit_log.hpp"

namespace amr {

struct MtpDevice {
    std::string vid;
    std::string pid;
    std::string vendor;
    std::string product;
    std::string friendly_name;
    std::string mtp_serial;
    std::string storage_name;
    std::string storage_id;
    bool connected = false;
};

struct MtpFolder {
    uint32_t id = 0;
    std::string name;
    int depth = 0;
};

struct MtpFile {
    uint32_t id = 0;
    std::string filename;
    uint64_t size_bytes = 0;
    uint32_t parent_id = 0;
    std::string storage_id;
    std::string filetype;
};

struct MtpFileSummary {
    size_t total_files = 0;
    uint64_t total_bytes = 0;
    bool parsed_ok = false;
    bool capped = false;
    std::string mtp_serial;
    std::string device_friendly_name;
    std::vector<MtpFile> sample;
};

class MtpModule {
public:
    MtpModule(RootBridge* rb, SafetyGate* sg, AuditLog* audit = nullptr);

    bool detect(MtpDevice& out);
    std::vector<MtpFolder> list_folders();
    MtpFileSummary list_files_summary(size_t sample_size = 3, size_t max_files = 100);

    struct FileOpResult {
        bool ok = false;
        bool denied = false;
        std::string deny_reason;
    };
    FileOpResult getfile(uint32_t file_id, const std::string& local_path);
    FileOpResult delfile(uint32_t file_id);
    FileOpResult sendfile(const std::string& local_path, uint32_t parent_folder_id);

private:
    RootBridge* rb_;
    SafetyGate* sg_;
    AuditLog* audit_;

    struct RunResult {
        int exit_code = -1;
        std::string stdout_data;
        std::string stderr_data;
        bool ok = false;
    };

    RunResult raw_run(const std::string& cmd_line);
    void audit_append(const std::string& op, const std::string& cmd,
                      int exit_code, const std::string& result,
                      const std::string& details);
};

} // namespace amr
