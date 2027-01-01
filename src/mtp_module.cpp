#include <amr/mtp_module.hpp>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <sstream>

namespace amr {

namespace {

constexpr const char* kTermuxBin = "/data/data/com.termux/files/usr/bin";
constexpr const char* kTermuxTmp = "/data/data/com.termux/files/usr/tmp";

std::string trim(const std::string& s) {
    std::string out = s;
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' ||
                            out.back() == ' ' || out.back() == '\t'))
        out.pop_back();
    size_t start = 0;
    while (start < out.size() &&
           (out[start] == ' ' || out[start] == '\t'))
        start++;
    if (start > 0) out.erase(0, start);
    return out;
}

std::string sh_quote(const std::string& s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out += c;
    }
    out += "'";
    return out;
}

uint32_t parse_u32(const std::string& s) {
    if (s.empty()) return 0;
    char* end = nullptr;
    unsigned long v = std::strtoul(s.c_str(), &end, 10);
    if (end == s.c_str()) return 0;
    if (v > 0xffffffffUL) return 0;
    return static_cast<uint32_t>(v);
}

uint64_t parse_u64(const std::string& s) {
    if (s.empty()) return 0;
    char* end = nullptr;
    unsigned long long v = std::strtoull(s.c_str(), &end, 10);
    if (end == s.c_str()) return 0;
    return static_cast<uint64_t>(v);
}

std::string read_file_all(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "r");
    if (!f) return "";
    std::string out;
    char buf[4096];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0)
        out.append(buf, n);
    std::fclose(f);
    return out;
}

} // namespace

MtpModule::MtpModule(RootBridge* rb, SafetyGate* sg, AuditLog* audit)
    : rb_(rb), sg_(sg), audit_(audit) {}

void MtpModule::audit_append(const std::string& op, const std::string& cmd,
                             int exit_code, const std::string& result,
                             const std::string& details) {
    if (!audit_) return;
    AuditLog::Entry e;
    e.timestamp = AuditLog::now_iso8601();
    e.operation = op;
    e.command = cmd;
    e.target_serial = sg_ ? sg_->target_serial() : "";
    e.customer_id = sg_ ? sg_->customer_id() : "";
    e.exit_code = exit_code;
    e.result = result;
    e.details = details;
    audit_->append(e);
}

MtpModule::RunResult MtpModule::raw_run(const std::string& cmd_line) {
    RunResult res;
    if (!rb_) { res.stderr_data = "no root bridge"; return res; }

    static int counter = 0;
    std::string out_file = std::string(kTermuxTmp) + "/mtp-out-" +
                           std::to_string(::getpid()) + "-" +
                           std::to_string(counter) + ".txt";
    std::string err_file = std::string(kTermuxTmp) + "/mtp-err-" +
                           std::to_string(::getpid()) + "-" +
                           std::to_string(counter) + ".txt";
    counter++;

    std::string full = std::string("PATH=") + kTermuxBin + ":$PATH " +
                       cmd_line + " > " + sh_quote(out_file) +
                       " 2> " + sh_quote(err_file);
    auto r = rb_->exec_root(full);
    res.exit_code = r.exit_code;
    res.stdout_data = read_file_all(out_file);
    res.stderr_data = read_file_all(err_file);
    ::unlink(out_file.c_str());
    ::unlink(err_file.c_str());
    res.ok = (r.exit_code == 0);
    return res;
}

bool MtpModule::detect(MtpDevice& out) {
    auto r = raw_run("mtp-detect");
    if (!r.ok && r.stdout_data.empty()) return false;
    std::istringstream iss(r.stdout_data);
    std::string line;
    while (std::getline(iss, line)) {
        auto p = line.find("(VID=");
        if (p == std::string::npos) continue;
        auto pid_pos = line.find("PID=", p);
        if (pid_pos == std::string::npos) continue;
        std::string vid = line.substr(p + 5, 4);
        std::string pid = line.substr(pid_pos + 4, 4);
        auto is_a = line.find("is a ");
        std::string desc;
        if (is_a != std::string::npos) {
            desc = line.substr(is_a + 5);
            if (!desc.empty() && desc.back() == '.') desc.pop_back();
        }
        auto space = desc.find(' ');
        std::string vendor = (space != std::string::npos) ? desc.substr(0, space) : desc;
        std::string product = (space != std::string::npos) ? desc.substr(space + 1) : "";
        out.vid = vid;
        out.pid = pid;
        out.vendor = vendor;
        out.product = product;
        out.connected = true;
        return true;
    }
    return false;
}

std::vector<MtpFolder> MtpModule::list_folders() {
    std::vector<MtpFolder> out;
    auto r = raw_run("mtp-folders");
    if (!r.ok) return out;
    std::istringstream iss(r.stdout_data);
    std::string line;
    bool past_storage = false;
    while (std::getline(iss, line)) {
        if (!past_storage) {
            if (line.rfind("Storage:", 0) == 0) past_storage = true;
            continue;
        }
        size_t pos = 0;
        while (pos < line.size() &&
               (line[pos] == ' ' || line[pos] == '\t')) pos++;
        size_t id_start = pos;
        while (pos < line.size() &&
               line[pos] >= '0' && line[pos] <= '9') pos++;
        if (pos == id_start) continue;
        uint32_t id = parse_u32(line.substr(id_start, pos - id_start));
        size_t ws_start = pos;
        while (pos < line.size() &&
               (line[pos] == ' ' || line[pos] == '\t')) pos++;
        int depth = static_cast<int>((pos - ws_start) / 2);
        std::string name = line.substr(pos);
        if (!name.empty() && name.back() == '\r') name.pop_back();
        if (name.empty()) continue;
        MtpFolder f;
        f.id = id;
        f.name = name;
        f.depth = depth;
        out.push_back(f);
    }
    return out;
}

MtpFileSummary MtpModule::list_files_summary(size_t sample_size, size_t max_files) {
    MtpFileSummary out;
    std::string cmd = "mtp-files";
    if (max_files > 0) {
        size_t max_lines = max_files * 10 + 100;
        cmd += " | head -" + std::to_string(max_lines);
    }
    auto r = raw_run(cmd);
    if (r.stdout_data.empty()) return out;

    std::istringstream iss(r.stdout_data);
    std::string line;
    uint32_t cur_id = 0;
    std::string cur_filename;
    uint64_t cur_size = 0;
    uint32_t cur_parent = 0;
    std::string cur_storage;
    std::string cur_type;
    bool in_file = false;
    bool have_id = false;

    auto flush = [&]() {
        if (!have_id) return;
        out.total_files++;
        out.total_bytes += cur_size;
        if (out.sample.size() < sample_size) {
            MtpFile f;
            f.id = cur_id;
            f.filename = cur_filename;
            f.size_bytes = cur_size;
            f.parent_id = cur_parent;
            f.storage_id = cur_storage;
            f.filetype = cur_type;
            out.sample.push_back(f);
        }
    };

    while (std::getline(iss, line)) {
        if (line.rfind("Listing File Information", 0) == 0) {
            auto sn = line.find("[SN:");
            if (sn != std::string::npos) {
                auto close = line.find(']', sn);
                if (close != std::string::npos)
                    out.mtp_serial = line.substr(sn + 4, close - sn - 4);
            }
            auto name_key = line.find("with name: ");
            if (name_key != std::string::npos) {
                auto sn2 = line.find(" [SN:", name_key);
                if (sn2 != std::string::npos)
                    out.device_friendly_name =
                        line.substr(name_key + 11, sn2 - name_key - 11);
            }
            continue;
        }
        if (line.rfind("File ID:", 0) == 0) {
            if (have_id) flush();
            cur_id = parse_u32(trim(line.substr(8)));
            cur_filename.clear();
            cur_size = 0;
            cur_parent = 0;
            cur_storage.clear();
            cur_type.clear();
            have_id = true;
            in_file = true;
            continue;
        }
        if (in_file) {
            std::string t = trim(line);
            if (t.rfind("Filename:", 0) == 0) {
                cur_filename = trim(t.substr(9));
            } else if (t.rfind("File size ", 0) == 0) {
                auto sp = t.find(' ', 10);
                if (sp != std::string::npos)
                    cur_size = parse_u64(t.substr(10, sp - 10));
            } else if (t.rfind("Parent ID:", 0) == 0) {
                cur_parent = parse_u32(trim(t.substr(10)));
            } else if (t.rfind("Storage ID:", 0) == 0) {
                cur_storage = trim(t.substr(11));
            } else if (t.rfind("Filetype:", 0) == 0) {
                cur_type = trim(t.substr(9));
            }
        }
    }
    if (have_id) flush();
    out.parsed_ok = true;
    if (max_files > 0 && out.total_files >= max_files) out.capped = true;
    return out;
}

MtpModule::FileOpResult MtpModule::getfile(uint32_t file_id,
                                            const std::string& local_path) {
    FileOpResult r;
    if (!sg_ || !sg_->is_customer_context_active()) {
        r.denied = true; r.deny_reason = "customer context not set"; return r;
    }
    std::string cmd = "mtp-getfile " + std::to_string(file_id) + " " + local_path;
    auto v = sg_->check(cmd);
    if (v.type == VerdictType::DENY) {
        r.denied = true; r.deny_reason = v.reason;
        audit_append("mtp_getfile", cmd, -1, "denied", v.reason);
        return r;
    }
    if (v.type == VerdictType::CONSENT_REQUIRED) {
        r.denied = true;
        r.deny_reason = "CONSENT_REQUIRED (Phase 5B): " + v.reason;
        return r;
    }
    auto res = raw_run(cmd);
    r.ok = res.ok;
    audit_append("mtp_getfile", cmd, res.exit_code, res.ok ? "ok" : "error", "");
    return r;
}

MtpModule::FileOpResult MtpModule::delfile(uint32_t file_id) {
    FileOpResult r;
    if (!sg_ || !sg_->is_customer_context_active()) {
        r.denied = true; r.deny_reason = "customer context not set"; return r;
    }
    std::string cmd = "mtp-delfile " + std::to_string(file_id);
    auto v = sg_->check(cmd);
    if (v.type == VerdictType::DENY) {
        r.denied = true; r.deny_reason = v.reason;
        audit_append("mtp_delfile", cmd, -1, "denied", v.reason);
        return r;
    }
    if (v.type == VerdictType::CONSENT_REQUIRED) {
        r.denied = true; r.deny_reason = "CONSENT_REQUIRED: " + v.reason;
        return r;
    }
    auto res = raw_run(cmd);
    r.ok = res.ok;
    audit_append("mtp_delfile", cmd, res.exit_code, res.ok ? "ok" : "error", "");
    return r;
}

MtpModule::FileOpResult MtpModule::sendfile(const std::string& local_path,
                                             uint32_t parent_folder_id) {
    FileOpResult r;
    if (!sg_ || !sg_->is_customer_context_active()) {
        r.denied = true; r.deny_reason = "customer context not set"; return r;
    }
    std::string cmd = "mtp-sendfile " + local_path + " " +
                      std::to_string(parent_folder_id);
    auto v = sg_->check(cmd);
    if (v.type == VerdictType::DENY) {
        r.denied = true; r.deny_reason = v.reason;
        audit_append("mtp_sendfile", cmd, -1, "denied", v.reason);
        return r;
    }
    if (v.type == VerdictType::CONSENT_REQUIRED) {
        r.denied = true; r.deny_reason = "CONSENT_REQUIRED: " + v.reason;
        return r;
    }
    auto res = raw_run(cmd);
    r.ok = res.ok;
    audit_append("mtp_sendfile", cmd, res.exit_code, res.ok ? "ok" : "error", "");
    return r;
}

} // namespace amr
