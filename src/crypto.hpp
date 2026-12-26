#pragma once
// Minecraft online-mode encryption primitives via Windows CNG (BCrypt) - no external
// crypto dependency.

#include <cstdint>
#include <optional>
#include <vector>

namespace probecraft {

// RSA-PKCS1-v1.5 encrypt `plaintext` with a DER SubjectPublicKeyInfo public key (the
// server's encryption-request key). nullopt on failure.
std::optional<std::vector<unsigned char>> RsaPkcs1Encrypt(
    const std::vector<unsigned char>& der_spki, const std::vector<unsigned char>& plaintext);

// SHA-1 digest (20 bytes) of `data`; empty on failure.
std::vector<unsigned char> Sha1(const std::vector<unsigned char>& data);

// AES-128-CFB8 stream cipher state for one direction (its own IV).
class AesCfb8 {
public:
    AesCfb8() = default;
    ~AesCfb8();
    AesCfb8(const AesCfb8&) = delete;
    AesCfb8& operator=(const AesCfb8&) = delete;

    bool Init(const std::vector<unsigned char>& key16);
    // Transform `data` in place: encrypt=true for outgoing, false for incoming.
    void Apply(std::vector<unsigned char>& data, bool encrypt);

private:
    void* alg_ = nullptr; // BCRYPT_ALG_HANDLE
    void* key_ = nullptr; // BCRYPT_KEY_HANDLE
    unsigned char iv_[16]{};
    bool ready_ = false;
};

} // namespace probecraft
