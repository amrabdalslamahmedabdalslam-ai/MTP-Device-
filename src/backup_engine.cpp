#include <amr/backup_engine.hpp>
#include <amr/crypto.hpp>

#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <fstream>

namespace amr {

namespace {


std::string to_hex(const unsigned char* d, size_t n) {
    static const char* hx = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; i++) {
        out += hx[d[i] >> 4];
        out += hx[d[i] & 0xf];
    }
    return out;
}

std::vector<uint8_t> from_hex(const std::string& h) {
    std::vector<uint8_t> out;
    if (h.size() % 2 != 0) return out;
    out.reserve(h.size() / 2);
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < h.size(); i += 2) {
        int hi = hv(h[i]);
        int lo = hv(h[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

bool mkdirs(const std::string& path) {
    if (path.empty()) return false;
    std::string cur;
    for (size_t i = 0; i < path.size(); i++) {
        cur += path[i];
        if (path[i] == '/') {
            if (::mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST)
                return false;
        }
    }
    if (path.back() != '/') {
        if (::mkdir(path.c_str(), 0755) != 0 && errno != EEXIST)
            return false;
    }
    return true;
}


bool file_exists(const std::string& path) {
    struct stat st;
    return ::stat(path.c_str(), &st) == 0;
}

uint64_t file_size_of(const std::string& path) {
    struct stat st;
    if (::stat(path.c_str(), &st) != 0) return 0;
    if (st.st_size < 0) return 0;
    return static_cast<uint64_t>(st.st_size);
}

bool write_file_binary(const std::string& path, const uint8_t* d, size_t n) {
    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) return false;
    bool ok = (std::fwrite(d, 1, n, f) == n);
    std::fclose(f);
    return ok;
}

} // namespace

BackupEngine::BackupEngine(ConsentManager* cm, AdbModule* adb, SafetyGate* sg,
                            AuditLog* audit)
    : cm_(cm), adb_(adb), sg_(sg), audit_(audit) {}

BackupResult BackupEngine::backup(const std::string& consent_id,
                                   const std::string& password,
                                   const std::vector<std::string>& remote_paths,
                                   uint64_t max_bytes) {
    BackupResult r;
    if (!cm_ || !adb_ || !sg_) { r.reason = "null dep"; return r; }

    // 1) Load + validate consent
    ConsentRecord consent;
    if (!cm_->load_consent(consent_id, consent)) {
        r.reason = "consent not found"; return r;
    }
    if (!cm_->is_valid(consent_id)) {
        r.reason = "consent revoked or expired"; return r;
    }
    if (consent.operation != "backup") {
        r.reason = "consent operation is '" + consent.operation +
                   "', need 'backup'";
        return r;
    }
    if (!sg_->is_customer_context_active()) {
        r.reason = "customer context not set"; return r;
    }
    if (consent.target_serial != sg_->target_serial()) {
        r.reason = "consent.target_serial != sg.target_serial"; return r;
    }
    if (consent.customer_id != sg_->customer_id()) {
        r.reason = "consent.customer_id != sg.customer_id"; return r;
    }
    if (password.empty()) { r.reason = "password empty"; return r; }
    if (remote_paths.empty()) { r.reason = "no remote paths"; return r; }

    // 2) Generate IDs + dirs
    std::string backup_id = ConsentManager::generate_uuid_v4();
    if (backup_id.empty()) { r.reason = "uuid failed"; return r; }

    std::string cpath = cm_->consent_path(consent_id);
    std::string suffix = "/consent.txt";
    if (cpath.size() <= suffix.size() ||
        cpath.substr(cpath.size() - suffix.size()) != suffix) {
        r.reason = "unexpected consent_path"; return r;
    }
    std::string session_dir = cpath.substr(0, cpath.size() - suffix.size());
    std::string backup_dir = session_dir + "/backups/" + backup_id;
    if (!mkdirs(backup_dir)) { r.reason = "mkdirs failed"; return r; }

    // 3) Salt + key derivation
    std::vector<uint8_t> salt;
    if (!Crypto::random_bytes(16, salt)) {
        r.reason = "salt rand failed"; return r;
    }
    std::vector<uint8_t> key;
    if (!Crypto::derive_key(password, salt, kKdfIterations, key)) {
        r.reason = "kdf failed"; return r;
    }
    std::string salt_path = backup_dir + "/salt.bin";
    if (!write_file_binary(salt_path, salt.data(), salt.size())) {
        r.reason = "write salt failed"; return r;
    }

    // 4) Register consent op for adb pull
    sg_->add_consent_op("adb pull");

    // 5) Open manifest for streaming write
    std::string manifest_path = backup_dir + "/manifest.txt";
    std::ofstream mf(manifest_path);
    if (!mf) {
        sg_->clear_consent_ops();
        r.reason = "manifest open failed";
        return r;
    }
    mf << "# AMR Backup Manifest v1\n";
    mf << "backup_id=" << backup_id << "\n";
    mf << "consent_id=" << consent_id << "\n";
    mf << "customer_id=" << consent.customer_id << "\n";
    mf << "target_serial=" << consent.target_serial << "\n";
    mf << "created_at=" << ConsentManager::iso8601_now() << "\n";
    mf << "kdf_iterations=" << kKdfIterations << "\n\n";

    // 6) Process each remote path
    int file_num = 0;
    for (const auto& remote : remote_paths) {
        file_num++;
        std::string temp_local = backup_dir + "/tmp_" +
                                 std::to_string(file_num) + ".bin";
        auto pull_res = adb_->pull(consent.target_serial, remote, temp_local);
        if (!pull_res.ok || !file_exists(temp_local)) {
            r.files_skipped++;
            if (file_exists(temp_local)) ::unlink(temp_local.c_str());
            continue;
        }
        uint64_t sz = file_size_of(temp_local);
        if (sz > max_bytes || (r.bytes_plain + sz) > max_bytes) {
            r.files_skipped++;
            r.bytes_skipped += sz;
            ::unlink(temp_local.c_str());
            continue;
        }
        std::string sha_plain = Crypto::sha256_file_hex(temp_local);
        if (sha_plain.empty()) {
            r.files_skipped++;
            ::unlink(temp_local.c_str());
            continue;
        }
        char name_buf[64];
        std::snprintf(name_buf, sizeof(name_buf), "%04d.enc", file_num);
        std::string enc_name = name_buf;
        std::string enc_path = backup_dir + "/" + enc_name;
        std::vector<uint8_t> tag, nonce;
        if (!Crypto::encrypt_file_gcm(key, temp_local, enc_path, tag, nonce)) {
            r.files_skipped++;
            ::unlink(temp_local.c_str());
            continue;
        }
        uint64_t enc_sz = file_size_of(enc_path);
        std::string sha_enc = Crypto::sha256_file_hex(enc_path);
        ::unlink(temp_local.c_str());

        mf << "# FILE\n";
        mf << "remote_path=" << remote << "\n";
        mf << "encrypted_name=" << enc_name << "\n";
        mf << "size_plain=" << sz << "\n";
        mf << "size_enc=" << enc_sz << "\n";
        mf << "sha256_plain=" << sha_plain << "\n";
        mf << "sha256_enc=" << sha_enc << "\n";
        mf << "nonce=" << to_hex(nonce.data(), nonce.size()) << "\n";
        mf << "tag=" << to_hex(tag.data(), tag.size()) << "\n\n";

        r.files_backed_up++;
        r.bytes_plain += sz;
        r.bytes_encrypted += enc_sz;
    }

    if (!mf.good()) {
        sg_->clear_consent_ops();
        r.reason = "manifest write error";
        return r;
    }
    mf.close();
    sg_->clear_consent_ops();

    // 7) Audit
    if (audit_) {
        AuditLog::Entry e;
        e.timestamp = AuditLog::now_iso8601();
        e.operation = "backup";
        e.command = "backup " + consent_id;
        e.target_serial = consent.target_serial;
        e.customer_id = consent.customer_id;
        e.exit_code = 0;
        e.result = r.files_backed_up > 0 ? "ok" : "empty";
        e.details = "files=" + std::to_string(r.files_backed_up) +
                    " bytes=" + std::to_string(r.bytes_plain);
        audit_->append(e);
    }

    r.ok = (r.files_backed_up > 0);
    if (!r.ok && r.reason.empty()) r.reason = "no files backed up";
    r.backup_id = backup_id;
    r.backup_dir = backup_dir;
    return r;
}

namespace {

struct ManifestEntry {
    std::string remote_path;
    std::string encrypted_name;
    uint64_t size_plain = 0;
    uint64_t size_enc = 0;
    std::string sha256_plain;
    std::string sha256_enc;
    std::string nonce_hex;
    std::string tag_hex;
};

std::vector<ManifestEntry> parse_manifest(const std::string& path) {
    std::vector<ManifestEntry> entries;
    std::ifstream mf(path);
    if (!mf) return entries;
    std::string line;
    ManifestEntry cur;
    bool in_file = false;
    while (std::getline(mf, line)) {
        if (line == "# FILE") {
            if (in_file && !cur.encrypted_name.empty())
                entries.push_back(cur);
            cur = ManifestEntry{};
            in_file = true;
            continue;
        }
        if (!in_file) continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string val = line.substr(eq + 1);
        if (k == "remote_path") cur.remote_path = val;
        else if (k == "encrypted_name") cur.encrypted_name = val;
        else if (k == "size_plain") cur.size_plain = std::strtoull(val.c_str(), nullptr, 10);
        else if (k == "size_enc") cur.size_enc = std::strtoull(val.c_str(), nullptr, 10);
        else if (k == "sha256_plain") cur.sha256_plain = val;
        else if (k == "sha256_enc") cur.sha256_enc = val;
        else if (k == "nonce") cur.nonce_hex = val;
        else if (k == "tag") cur.tag_hex = val;
    }
    if (in_file && !cur.encrypted_name.empty()) entries.push_back(cur);
    return entries;
}

} // namespace

BackupVerifyResult BackupEngine::verify(const std::string& backup_dir) const {
    BackupVerifyResult v;
    std::string manifest_path = backup_dir + "/manifest.txt";
    auto entries = parse_manifest(manifest_path);
    if (entries.empty()) {
        v.reason = "manifest missing or empty";
        return v;
    }
    for (const auto& e : entries) {
        std::string enc_path = backup_dir + "/" + e.encrypted_name;
        if (!file_exists(enc_path)) {
            v.files_failed++;
            v.failures.push_back(e.encrypted_name + ": missing");
            continue;
        }
        std::string actual = Crypto::sha256_file_hex(enc_path);
        if (actual != e.sha256_enc) {
            v.files_failed++;
            v.failures.push_back(e.encrypted_name + ": sha256 mismatch");
            continue;
        }
        v.files_verified++;
    }
    v.ok = (v.files_failed == 0);
    return v;
}

BackupVerifyResult BackupEngine::verify_with_password(
    const std::string& backup_dir, const std::string& password) const {
    BackupVerifyResult v;
    if (password.empty()) { v.reason = "password empty"; return v; }

    std::string salt_path = backup_dir + "/salt.bin";
    FILE* sf = std::fopen(salt_path.c_str(), "rb");
    if (!sf) { v.reason = "salt.bin not found"; return v; }
    std::vector<uint8_t> salt;
    unsigned char sbuf[64];
    size_t sn;
    while ((sn = std::fread(sbuf, 1, sizeof(sbuf), sf)) > 0)
        salt.insert(salt.end(), sbuf, sbuf + sn);
    std::fclose(sf);

    std::vector<uint8_t> key;
    if (!Crypto::derive_key(password, salt, kKdfIterations, key)) {
        v.reason = "kdf failed";
        return v;
    }

    std::string manifest_path = backup_dir + "/manifest.txt";
    auto entries = parse_manifest(manifest_path);
    if (entries.empty()) {
        v.reason = "manifest missing or empty";
        return v;
    }

    for (const auto& e : entries) {
        std::string enc_path = backup_dir + "/" + e.encrypted_name;
        if (!file_exists(enc_path)) {
            v.files_failed++;
            v.failures.push_back(e.encrypted_name + ": missing");
            continue;
        }
        std::vector<uint8_t> nonce = from_hex(e.nonce_hex);
        std::vector<uint8_t> tag = from_hex(e.tag_hex);
        if (nonce.size() != 12 || tag.size() != 16) {
            v.files_failed++;
            v.failures.push_back(e.encrypted_name + ": bad nonce/tag");
            continue;
        }
        std::string dec_path = backup_dir + "/tmp_verify_" + e.encrypted_name;
        if (!Crypto::decrypt_file_gcm(key, enc_path, dec_path, tag, nonce)) {
            v.files_failed++;
            v.failures.push_back(e.encrypted_name + ": decrypt failed");
            ::unlink(dec_path.c_str());
            continue;
        }
        std::string actual = Crypto::sha256_file_hex(dec_path);
        ::unlink(dec_path.c_str());
        if (actual != e.sha256_plain) {
            v.files_failed++;
            v.failures.push_back(e.encrypted_name + ": plaintext sha mismatch");
            continue;
        }
        v.files_verified++;
    }
    v.ok = (v.files_failed == 0);
    return v;
}


RestoreResult BackupEngine::restore(const std::string& backup_dir,
                                    const std::string& password,
                                    const std::string& target_dir) const {
    RestoreResult r;
    if (password.empty()) { r.reason = "password empty"; return r; }
    if (target_dir.empty()) { r.reason = "target_dir empty"; return r; }

    // 1) Read salt
    std::string salt_path = backup_dir + "/salt.bin";
    FILE* sf = std::fopen(salt_path.c_str(), "rb");
    if (!sf) { r.reason = "salt.bin not found"; return r; }
    std::vector<uint8_t> salt;
    unsigned char sbuf[64];
    size_t sn;
    while ((sn = std::fread(sbuf, 1, sizeof(sbuf), sf)) > 0)
        salt.insert(salt.end(), sbuf, sbuf + sn);
    std::fclose(sf);

    // 2) Derive key
    std::vector<uint8_t> key;
    if (!Crypto::derive_key(password, salt, kKdfIterations, key)) {
        r.reason = "kdf failed";
        return r;
    }

    // 3) Parse manifest
    std::string manifest_path = backup_dir + "/manifest.txt";
    auto entries = parse_manifest(manifest_path);
    if (entries.empty()) {
        r.reason = "manifest missing or empty";
        return r;
    }

    // 4) Ensure target_dir exists
    if (!mkdirs(target_dir)) {
        r.reason = "target_dir mkdirs failed";
        return r;
    }

    // 5) For each entry: decrypt + verify sha256_plain + place under target_dir
    for (const auto& e : entries) {
        std::string enc_path = backup_dir + "/" + e.encrypted_name;
        if (!file_exists(enc_path)) {
            r.files_failed++;
            r.failures.push_back(e.encrypted_name + ": missing");
            continue;
        }
        std::vector<uint8_t> nonce = from_hex(e.nonce_hex);
        std::vector<uint8_t> tag = from_hex(e.tag_hex);
        if (nonce.size() != 12 || tag.size() != 16) {
            r.files_failed++;
            r.failures.push_back(e.encrypted_name + ": bad nonce/tag");
            continue;
        }

        std::string tmp_dec = target_dir + "/.tmp_" + e.encrypted_name;
        if (!Crypto::decrypt_file_gcm(key, enc_path, tmp_dec, tag, nonce)) {
            r.files_failed++;
            r.failures.push_back(e.encrypted_name + ": decrypt failed");
            ::unlink(tmp_dec.c_str());
            continue;
        }

        std::string actual = Crypto::sha256_file_hex(tmp_dec);
        if (actual != e.sha256_plain) {
            r.files_failed++;
            r.failures.push_back(e.encrypted_name + ": plaintext sha mismatch");
            ::unlink(tmp_dec.c_str());
            continue;
        }

        // Output file: use last path component of remote_path
        std::string out_name = e.remote_path;
        auto slash = out_name.find_last_of('/');
        if (slash != std::string::npos) out_name = out_name.substr(slash + 1);
        if (out_name.empty()) out_name = e.encrypted_name + ".bin";

        std::string final_path = target_dir + "/" + out_name;
        if (::rename(tmp_dec.c_str(), final_path.c_str()) != 0) {
            r.files_failed++;
            r.failures.push_back(e.encrypted_name + ": rename failed");
            ::unlink(tmp_dec.c_str());
            continue;
        }

        r.files_restored++;
        r.bytes_restored += e.size_plain;
    }

    r.ok = (r.files_failed == 0 && r.files_restored > 0);
    if (!r.ok && r.reason.empty() && r.files_restored == 0)
        r.reason = "no files restored";
    return r;
}

} // namespace amr
