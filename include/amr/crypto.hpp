#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace amr {

class Crypto {
public:
    static bool derive_key(const std::string& password,
                           const std::vector<uint8_t>& salt,
                           int iterations,
                           std::vector<uint8_t>& out_key);

    static bool encrypt_gcm(const std::vector<uint8_t>& key,
                            const std::vector<uint8_t>& plaintext,
                            std::vector<uint8_t>& ciphertext,
                            std::vector<uint8_t>& tag,
                            std::vector<uint8_t>& nonce);

    static bool decrypt_gcm(const std::vector<uint8_t>& key,
                            const std::vector<uint8_t>& ciphertext,
                            const std::vector<uint8_t>& tag,
                            const std::vector<uint8_t>& nonce,
                            std::vector<uint8_t>& plaintext);

    // Phase 6A.3: streaming file encryption (for large backups)
    static bool encrypt_file_gcm(const std::vector<uint8_t>& key,
                                 const std::string& in_path,
                                 const std::string& out_path,
                                 std::vector<uint8_t>& tag,
                                 std::vector<uint8_t>& nonce);

    static bool decrypt_file_gcm(const std::vector<uint8_t>& key,
                                 const std::string& in_path,
                                 const std::string& out_path,
                                 const std::vector<uint8_t>& tag,
                                 const std::vector<uint8_t>& nonce);

    static std::string sha256_hex(const std::vector<uint8_t>& data);
    static std::string sha256_file_hex(const std::string& path);

    static bool random_bytes(size_t n, std::vector<uint8_t>& out);
};

} // namespace amr
