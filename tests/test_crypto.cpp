#include <amr/crypto.hpp>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

static int g_passed = 0, g_failed = 0;
#define CHECK(cond) do { \
    if (cond) { g_passed++; } \
    else { g_failed++; \
        std::cerr << "FAIL: " << #cond \
                  << " at " << __FILE__ << ":" << __LINE__ << "\n"; } \
} while (0)

static std::vector<uint8_t> S(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

static std::string tmpdir() {
    const char* t = std::getenv("TMPDIR");
    return (t && t[0]) ? std::string(t) : std::string(".");
}

int main() {
    // 1) Random bytes - length + different on each call
    {
        std::vector<uint8_t> a, b;
        CHECK(amr::Crypto::random_bytes(32, a));
        CHECK(a.size() == 32);
        CHECK(amr::Crypto::random_bytes(32, b));
        CHECK(a != b);
        std::vector<uint8_t> z;
        CHECK(amr::Crypto::random_bytes(0, z));
        CHECK(z.empty());
    }

    // 2) SHA-256 known vectors
    {
        CHECK(amr::Crypto::sha256_hex(S("")) ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        CHECK(amr::Crypto::sha256_hex(S("abc")) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        CHECK(amr::Crypto::sha256_hex(S("hello")) ==
              "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
    }

    // 3) SHA-256 file
    {
        std::string p = tmpdir() + "/crypto_test.bin";
        std::ofstream f(p, std::ios::binary);
        f << "abc";
        f.close();
        CHECK(amr::Crypto::sha256_file_hex(p) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        std::remove(p.c_str());
        CHECK(amr::Crypto::sha256_file_hex("/nonexistent_file_xyz") == "");
    }

    // 4) PBKDF2-HMAC-SHA256 known vector
    //   password="password", salt="salt", iter=1, keylen=32
    //   expected = 120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b
    {
        std::vector<uint8_t> key;
        CHECK(amr::Crypto::derive_key("password", S("salt"), 1, key));
        CHECK(key.size() == 32);
        auto hex = amr::Crypto::sha256_hex(key);  // any deterministic hash
        // We can't use sha256_hex directly for comparison; print key hex instead
        static const char* hx = "0123456789abcdef";
        std::string key_hex;
        for (uint8_t b : key) { key_hex += hx[b >> 4]; key_hex += hx[b & 0xf]; }
        std::cout << "PBKDF2(1) = " << key_hex << "\n";
        CHECK(key_hex ==
              "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
    }
    //   password="password", salt="salt", iter=2
    //   expected = ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43
    {
        std::vector<uint8_t> key;
        CHECK(amr::Crypto::derive_key("password", S("salt"), 2, key));
        static const char* hx = "0123456789abcdef";
        std::string key_hex;
        for (uint8_t b : key) { key_hex += hx[b >> 4]; key_hex += hx[b & 0xf]; }
        std::cout << "PBKDF2(2) = " << key_hex << "\n";
        CHECK(key_hex ==
              "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");
    }
    //   error cases
    {
        std::vector<uint8_t> key;
        CHECK(!amr::Crypto::derive_key("", S("salt"), 1, key));
        CHECK(!amr::Crypto::derive_key("password", S("salt"), 0, key));
    }

    // 5) AES-256-GCM round-trip
    {
        std::vector<uint8_t> key(32, 0x42);
        auto pt = S("The quick brown fox jumps over the lazy dog");
        std::vector<uint8_t> ct, tag, nonce, back;
        CHECK(amr::Crypto::encrypt_gcm(key, pt, ct, tag, nonce));
        CHECK(ct.size() == pt.size());
        CHECK(tag.size() == 16);
        CHECK(nonce.size() == 12);
        CHECK(amr::Crypto::decrypt_gcm(key, ct, tag, nonce, back));
        CHECK(back == pt);
    }
    //   empty plaintext
    {
        std::vector<uint8_t> key(32, 0x42);
        std::vector<uint8_t> pt;
        std::vector<uint8_t> ct, tag, nonce, back;
        CHECK(amr::Crypto::encrypt_gcm(key, pt, ct, tag, nonce));
        CHECK(ct.empty());
        CHECK(amr::Crypto::decrypt_gcm(key, ct, tag, nonce, back));
        CHECK(back.empty());
    }
    //   wrong key -> decrypt fails
    {
        std::vector<uint8_t> key(32, 0x42);
        std::vector<uint8_t> key2(32, 0x43);
        auto pt = S("secret message");
        std::vector<uint8_t> ct, tag, nonce, back;
        CHECK(amr::Crypto::encrypt_gcm(key, pt, ct, tag, nonce));
        CHECK(!amr::Crypto::decrypt_gcm(key2, ct, tag, nonce, back));
    }
    //   tampered tag -> decrypt fails
    {
        std::vector<uint8_t> key(32, 0x42);
        auto pt = S("secret message");
        std::vector<uint8_t> ct, tag, nonce, back;
        CHECK(amr::Crypto::encrypt_gcm(key, pt, ct, tag, nonce));
        tag[0] ^= 0xff;
        CHECK(!amr::Crypto::decrypt_gcm(key, ct, tag, nonce, back));
    }
    //   tampered ciphertext -> decrypt fails
    {
        std::vector<uint8_t> key(32, 0x42);
        auto pt = S("secret message");
        std::vector<uint8_t> ct, tag, nonce, back;
        CHECK(amr::Crypto::encrypt_gcm(key, pt, ct, tag, nonce));
        ct[0] ^= 0xff;
        CHECK(!amr::Crypto::decrypt_gcm(key, ct, tag, nonce, back));
    }
    //   wrong key size -> encrypt fails
    {
        std::vector<uint8_t> key(16, 0x42);
        std::vector<uint8_t> ct, tag, nonce;
        CHECK(!amr::Crypto::encrypt_gcm(key, S("x"), ct, tag, nonce));
    }
    //   wrong nonce size -> decrypt fails
    {
        std::vector<uint8_t> key(32, 0x42);
        auto pt = S("x");
        std::vector<uint8_t> ct, tag, nonce, back;
        CHECK(amr::Crypto::encrypt_gcm(key, pt, ct, tag, nonce));
        nonce.resize(8);
        CHECK(!amr::Crypto::decrypt_gcm(key, ct, tag, nonce, back));
    }
    //   different nonces on each encrypt
    {
        std::vector<uint8_t> key(32, 0x42);
        std::vector<uint8_t> ct1, tag1, nonce1, ct2, tag2, nonce2;
        amr::Crypto::encrypt_gcm(key, S("same"), ct1, tag1, nonce1);
        amr::Crypto::encrypt_gcm(key, S("same"), ct2, tag2, nonce2);
        CHECK(nonce1 != nonce2);
        CHECK(ct1 != ct2);  // different nonce -> different ciphertext
    }

    std::cout << "test_crypto: passed=" << g_passed
              << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
