#include <amr/crypto.hpp>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <cstdio>
#include <cstring>

namespace amr {

namespace {

std::string to_hex(const unsigned char* data, size_t len) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out += hex[data[i] >> 4];
        out += hex[data[i] & 0xf];
    }
    return out;
}

} // namespace

bool Crypto::random_bytes(size_t n, std::vector<uint8_t>& out) {
    out.resize(n);
    if (n == 0) return true;
    if (RAND_bytes(out.data(), static_cast<int>(n)) != 1) return false;
    return true;
}

bool Crypto::derive_key(const std::string& password,
                        const std::vector<uint8_t>& salt,
                        int iterations,
                        std::vector<uint8_t>& out_key) {
    if (iterations < 1) return false;
    if (password.empty()) return false;
    out_key.resize(32);
    if (PKCS5_PBKDF2_HMAC(password.data(),
                          static_cast<int>(password.size()),
                          salt.data(),
                          static_cast<int>(salt.size()),
                          iterations,
                          EVP_sha256(),
                          32,
                          out_key.data()) != 1) {
        return false;
    }
    return true;
}

bool Crypto::encrypt_gcm(const std::vector<uint8_t>& key,
                         const std::vector<uint8_t>& plaintext,
                         std::vector<uint8_t>& ciphertext,
                         std::vector<uint8_t>& tag,
                         std::vector<uint8_t>& nonce) {
    if (key.size() != 32) return false;

    nonce.resize(12);
    if (RAND_bytes(nonce.data(), 12) != 1) return false;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    bool ok = false;
    int len = 0;
    int total = 0;
    ciphertext.assign(plaintext.size() + 16, 0);
    tag.assign(16, 0);

    do {
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(),
                               nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                12, nullptr) != 1) break;
        if (EVP_EncryptInit_ex(ctx, nullptr, nullptr,
                               key.data(), nonce.data()) != 1) break;

        if (!plaintext.empty()) {
            if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len,
                                  plaintext.data(),
                                  static_cast<int>(plaintext.size())) != 1) break;
            total = len;
        }
        if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + total, &len) != 1)
            break;
        total += len;
        ciphertext.resize(static_cast<size_t>(total));

        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                                16, tag.data()) != 1) break;
        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool Crypto::decrypt_gcm(const std::vector<uint8_t>& key,
                         const std::vector<uint8_t>& ciphertext,
                         const std::vector<uint8_t>& tag,
                         const std::vector<uint8_t>& nonce,
                         std::vector<uint8_t>& plaintext) {
    if (key.size() != 32) return false;
    if (tag.size() != 16) return false;
    if (nonce.size() != 12) return false;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    bool ok = false;
    int len = 0;
    int total = 0;
    plaintext.assign(ciphertext.size() + 16, 0);

    do {
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(),
                               nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                12, nullptr) != 1) break;
        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr,
                               key.data(), nonce.data()) != 1) break;

        if (!ciphertext.empty()) {
            if (EVP_DecryptUpdate(ctx, plaintext.data(), &len,
                                  ciphertext.data(),
                                  static_cast<int>(ciphertext.size())) != 1) break;
            total = len;
        }

        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                const_cast<uint8_t*>(tag.data())) != 1) break;

        if (EVP_DecryptFinal_ex(ctx, plaintext.data() + total, &len) != 1)
            break;
        total += len;
        plaintext.resize(static_cast<size_t>(total));
        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

std::string Crypto::sha256_hex(const std::vector<uint8_t>& data) {
    unsigned char out[SHA256_DIGEST_LENGTH];
    SHA256(data.empty() ? nullptr : data.data(), data.size(), out);
    return to_hex(out, SHA256_DIGEST_LENGTH);
}

std::string Crypto::sha256_file_hex(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return "";

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) { std::fclose(f); return ""; }

    bool ok = false;
    unsigned char out[SHA256_DIGEST_LENGTH];
    unsigned int out_len = 0;

    do {
        if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) break;

        char buf[8192];
        size_t n;
        while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) {
            if (EVP_DigestUpdate(ctx, buf, n) != 1) break;
        }
        if (std::ferror(f)) break;

        if (EVP_DigestFinal_ex(ctx, out, &out_len) != 1) break;
        ok = true;
    } while (false);

    EVP_MD_CTX_free(ctx);
    std::fclose(f);

    if (!ok) return "";
    return to_hex(out, SHA256_DIGEST_LENGTH);
}


bool Crypto::encrypt_file_gcm(const std::vector<uint8_t>& key,
                              const std::string& in_path,
                              const std::string& out_path,
                              std::vector<uint8_t>& tag,
                              std::vector<uint8_t>& nonce) {
    if (key.size() != 32) return false;

    FILE* fin = std::fopen(in_path.c_str(), "rb");
    if (!fin) return false;
    FILE* fout = std::fopen(out_path.c_str(), "wb");
    if (!fout) { std::fclose(fin); return false; }

    nonce.resize(12);
    if (RAND_bytes(nonce.data(), 12) != 1) {
        std::fclose(fin); std::fclose(fout); return false;
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { std::fclose(fin); std::fclose(fout); return false; }

    bool ok = false;
    do {
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(),
                               nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                12, nullptr) != 1) break;
        if (EVP_EncryptInit_ex(ctx, nullptr, nullptr,
                               key.data(), nonce.data()) != 1) break;

        unsigned char in_buf[65536];
        unsigned char out_buf[65536 + 32];
        size_t n;
        int out_len = 0;
        bool fail = false;
        while ((n = std::fread(in_buf, 1, sizeof(in_buf), fin)) > 0) {
            if (EVP_EncryptUpdate(ctx, out_buf, &out_len,
                                  in_buf, static_cast<int>(n)) != 1) {
                fail = true; break;
            }
            if (out_len > 0 &&
                std::fwrite(out_buf, 1, static_cast<size_t>(out_len), fout) !=
                    static_cast<size_t>(out_len)) {
                fail = true; break;
            }
        }
        if (fail || std::ferror(fin)) break;

        int final_len = 0;
        if (EVP_EncryptFinal_ex(ctx, out_buf, &final_len) != 1) break;
        if (final_len > 0 &&
            std::fwrite(out_buf, 1, static_cast<size_t>(final_len), fout) !=
                static_cast<size_t>(final_len)) break;

        tag.assign(16, 0);
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                                16, tag.data()) != 1) break;
        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    std::fclose(fin);
    std::fclose(fout);
    return ok;
}

bool Crypto::decrypt_file_gcm(const std::vector<uint8_t>& key,
                              const std::string& in_path,
                              const std::string& out_path,
                              const std::vector<uint8_t>& tag,
                              const std::vector<uint8_t>& nonce) {
    if (key.size() != 32) return false;
    if (tag.size() != 16) return false;
    if (nonce.size() != 12) return false;

    FILE* fin = std::fopen(in_path.c_str(), "rb");
    if (!fin) return false;
    FILE* fout = std::fopen(out_path.c_str(), "wb");
    if (!fout) { std::fclose(fin); return false; }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { std::fclose(fin); std::fclose(fout); return false; }

    bool ok = false;
    do {
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(),
                               nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                12, nullptr) != 1) break;
        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr,
                               key.data(), nonce.data()) != 1) break;

        unsigned char in_buf[65536];
        unsigned char out_buf[65536 + 32];
        size_t n;
        int out_len = 0;
        bool fail = false;
        while ((n = std::fread(in_buf, 1, sizeof(in_buf), fin)) > 0) {
            if (EVP_DecryptUpdate(ctx, out_buf, &out_len,
                                  in_buf, static_cast<int>(n)) != 1) {
                fail = true; break;
            }
            if (out_len > 0 &&
                std::fwrite(out_buf, 1, static_cast<size_t>(out_len), fout) !=
                    static_cast<size_t>(out_len)) {
                fail = true; break;
            }
        }
        if (fail || std::ferror(fin)) break;

        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                const_cast<uint8_t*>(tag.data())) != 1) break;

        int final_len = 0;
        if (EVP_DecryptFinal_ex(ctx, out_buf, &final_len) != 1) break;
        if (final_len > 0 &&
            std::fwrite(out_buf, 1, static_cast<size_t>(final_len), fout) !=
                static_cast<size_t>(final_len)) break;
        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    std::fclose(fin);
    std::fclose(fout);
    return ok;
}

} // namespace amr
