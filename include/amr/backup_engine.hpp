#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "consent.hpp"
#include "adb_module.hpp"
#include "safety_gate.hpp"
#include "audit_log.hpp"

namespace amr {

struct BackupResult {
    bool ok = false;
    std::string reason;
    std::string backup_id;
    std::string backup_dir;
    size_t files_backed_up = 0;
    uint64_t bytes_plain = 0;
    uint64_t bytes_encrypted = 0;
    size_t files_skipped = 0;
    uint64_t bytes_skipped = 0;
};

struct BackupVerifyResult {
    bool ok = false;
    std::string reason;
    size_t files_verified = 0;
    size_t files_failed = 0;
    std::vector<std::string> failures;
};

struct RestoreResult {
    bool ok = false;
    std::string reason;
    size_t files_restored = 0;
    size_t files_failed = 0;
    uint64_t bytes_restored = 0;
    std::vector<std::string> failures;
};

class BackupEngine {
public:
    BackupEngine(ConsentManager* cm, AdbModule* adb, SafetyGate* sg,
                 AuditLog* audit = nullptr);

    BackupResult backup(const std::string& consent_id,
                        const std::string& password,
                        const std::vector<std::string>& remote_paths,
                        uint64_t max_bytes = 100ULL * 1024 * 1024);

    BackupVerifyResult verify(const std::string& backup_dir) const;
    BackupVerifyResult verify_with_password(const std::string& backup_dir,
                                            const std::string& password) const;

    // Phase 6A.5: local restore (decrypt backup_dir -> target_dir).
    // Does NOT push to device (that is Phase 5B).
    RestoreResult restore(const std::string& backup_dir,
                          const std::string& password,
                          const std::string& target_dir) const;

    static constexpr int kKdfIterations = 600000;

private:
    ConsentManager* cm_;
    AdbModule* adb_;
    SafetyGate* sg_;
    AuditLog* audit_;
};

} // namespace amr
