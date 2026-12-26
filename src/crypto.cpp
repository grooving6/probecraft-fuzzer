#include "crypto.hpp"

#include <cstring>

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

namespace probecraft {

namespace {

struct Der {
    const unsigned char* p;
    const unsigned char* end;
    bool ok = true;
    const unsigned char* Read(unsigned expect_tag, std::size_t& len) {
        if (p >= end || *p != expect_tag) { ok = false; return nullptr; }
        ++p;
        if (p >= end) { ok = false; return nullptr; }
        std::size_t l = *p++;
        if (l & 0x80) {
            const int n = l & 0x7F;
            if (n == 0 || n > 4 || p + n > end) { ok = false; return nullptr; }
            l = 0;
            for (int i = 0; i < n; ++i) { l = (l << 8) | *p++; }
        }
        if (p + l > end) { ok = false; return nullptr; }
        const unsigned char* content = p;
        len = l;
        return content;
    }
};

bool ParseRsaSpki(const std::vector<unsigned char>& der,
                  std::vector<unsigned char>& modulus, std::vector<unsigned char>& exponent)
{
    Der d{der.data(), der.data() + der.size()};
    std::size_t len = 0;
    const unsigned char* seq = d.Read(0x30, len);
    if (!d.ok) { return false; }
    Der top{seq, seq + len};
    std::size_t alen = 0;
    const unsigned char* alg = top.Read(0x30, alen);
    if (!top.ok) { return false; }
    top.p = alg + alen;
    std::size_t blen = 0;
    const unsigned char* bits = top.Read(0x03, blen);
    if (!top.ok || blen < 1) { return false; }
    Der inner{bits + 1, bits + blen};
    std::size_t rlen = 0;
    const unsigned char* rsaseq = inner.Read(0x30, rlen);
    if (!inner.ok) { return false; }
    Der rsa{rsaseq, rsaseq + rlen};
    std::size_t mlen = 0;
    const unsigned char* m = rsa.Read(0x02, mlen);
    if (!rsa.ok) { return false; }
    rsa.p = m + mlen;
    std::size_t elen = 0;
    const unsigned char* e = rsa.Read(0x02, elen);
    if (!rsa.ok) { return false; }
    auto strip = [](const unsigned char* q, std::size_t n) {
        while (n > 1 && q[0] == 0x00) { ++q; --n; }
        return std::vector<unsigned char>(q, q + n);
    };
    modulus = strip(m, mlen);
    exponent = strip(e, elen);
    return !modulus.empty() && !exponent.empty();
}

} // namespace

std::optional<std::vector<unsigned char>> RsaPkcs1Encrypt(
    const std::vector<unsigned char>& der_spki, const std::vector<unsigned char>& plaintext)
{
    std::vector<unsigned char> mod, exp;
    if (!ParseRsaSpki(der_spki, mod, exp)) { return std::nullopt; }

    BCRYPT_RSAKEY_BLOB hdr{};
    hdr.Magic = BCRYPT_RSAPUBLIC_MAGIC;
    hdr.BitLength = static_cast<ULONG>(mod.size() * 8);
    hdr.cbPublicExp = static_cast<ULONG>(exp.size());
    hdr.cbModulus = static_cast<ULONG>(mod.size());
    hdr.cbPrime1 = 0;
    hdr.cbPrime2 = 0;

    std::vector<unsigned char> blob(sizeof(hdr) + exp.size() + mod.size());
    std::memcpy(blob.data(), &hdr, sizeof(hdr));
    std::memcpy(blob.data() + sizeof(hdr), exp.data(), exp.size());
    std::memcpy(blob.data() + sizeof(hdr) + exp.size(), mod.data(), mod.size());

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0) != STATUS_SUCCESS) { return std::nullopt; }
    BCRYPT_KEY_HANDLE key = nullptr;
    NTSTATUS st = BCryptImportKeyPair(alg, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key,
                                      blob.data(), static_cast<ULONG>(blob.size()), 0);
    if (st != STATUS_SUCCESS) { BCryptCloseAlgorithmProvider(alg, 0); return std::nullopt; }

    ULONG out_len = 0;
    st = BCryptEncrypt(key, const_cast<PUCHAR>(plaintext.data()), static_cast<ULONG>(plaintext.size()),
                       nullptr, nullptr, 0, nullptr, 0, &out_len, BCRYPT_PAD_PKCS1);
    std::optional<std::vector<unsigned char>> result;
    if (st == STATUS_SUCCESS) {
        std::vector<unsigned char> out(out_len);
        ULONG written = 0;
        st = BCryptEncrypt(key, const_cast<PUCHAR>(plaintext.data()), static_cast<ULONG>(plaintext.size()),
                           nullptr, nullptr, 0, out.data(), out_len, &written, BCRYPT_PAD_PKCS1);
        if (st == STATUS_SUCCESS) { out.resize(written); result = std::move(out); }
    }
    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);
    return result;
}

AesCfb8::~AesCfb8()
{
    if (key_) { BCryptDestroyKey(static_cast<BCRYPT_KEY_HANDLE>(key_)); }
    if (alg_) { BCryptCloseAlgorithmProvider(static_cast<BCRYPT_ALG_HANDLE>(alg_), 0); }
}

bool AesCfb8::Init(const std::vector<unsigned char>& key16)
{
    if (key16.size() != 16) { return false; }
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != STATUS_SUCCESS) { return false; }
    if (BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB,
                          sizeof(BCRYPT_CHAIN_MODE_ECB), 0) != STATUS_SUCCESS) {
        BCryptCloseAlgorithmProvider(alg, 0); return false;
    }
    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCryptGenerateSymmetricKey(alg, &key, nullptr, 0,
                                   const_cast<PUCHAR>(key16.data()), 16, 0) != STATUS_SUCCESS) {
        BCryptCloseAlgorithmProvider(alg, 0); return false;
    }
    alg_ = alg;
    key_ = key;
    std::memcpy(iv_, key16.data(), 16);
    ready_ = true;
    return true;
}

void AesCfb8::Apply(std::vector<unsigned char>& data, bool encrypt)
{
    if (!ready_) { return; }
    unsigned char enc[16];
    for (std::size_t i = 0; i < data.size(); ++i) {
        ULONG written = 0;
        if (BCryptEncrypt(static_cast<BCRYPT_KEY_HANDLE>(key_), iv_, 16, nullptr, nullptr, 0,
                          enc, 16, &written, 0) != STATUS_SUCCESS) {
            return;
        }
        const unsigned char in = data[i];
        const unsigned char out = static_cast<unsigned char>(in ^ enc[0]);
        const unsigned char feedback = encrypt ? out : in;
        std::memmove(iv_, iv_ + 1, 15);
        iv_[15] = feedback;
        data[i] = out;
    }
}

std::vector<unsigned char> Sha1(const std::vector<unsigned char>& data)
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, nullptr, 0) != STATUS_SUCCESS) { return {}; }
    std::vector<unsigned char> digest(20);
    const NTSTATUS rc = BCryptHash(alg, nullptr, 0,
                                   const_cast<unsigned char*>(data.data()), static_cast<ULONG>(data.size()),
                                   digest.data(), static_cast<ULONG>(digest.size()));
    BCryptCloseAlgorithmProvider(alg, 0);
    if (rc != STATUS_SUCCESS) { return {}; }
    return digest;
}

} // namespace probecraft

#else // ===== POSIX (OpenSSL) =====

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

namespace probecraft {

std::vector<unsigned char> Sha1(const std::vector<unsigned char>& data)
{
    std::vector<unsigned char> digest(SHA_DIGEST_LENGTH);
    SHA1(data.data(), data.size(), digest.data());
    return digest;
}

std::optional<std::vector<unsigned char>> RsaPkcs1Encrypt(
    const std::vector<unsigned char>& der_spki, const std::vector<unsigned char>& plaintext)
{
    const unsigned char* p = der_spki.data();
    EVP_PKEY* pkey = d2i_PUBKEY(nullptr, &p, static_cast<long>(der_spki.size()));
    if (!pkey) { return std::nullopt; }

    std::optional<std::vector<unsigned char>> result;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey, nullptr);
    if (ctx && EVP_PKEY_encrypt_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) > 0) {
        std::size_t outlen = 0;
        if (EVP_PKEY_encrypt(ctx, nullptr, &outlen, plaintext.data(), plaintext.size()) > 0) {
            std::vector<unsigned char> out(outlen);
            if (EVP_PKEY_encrypt(ctx, out.data(), &outlen, plaintext.data(), plaintext.size()) > 0) {
                out.resize(outlen);
                result = std::move(out);
            }
        }
    }
    if (ctx) { EVP_PKEY_CTX_free(ctx); }
    EVP_PKEY_free(pkey);
    return result;
}

AesCfb8::~AesCfb8()
{
    if (key_) { EVP_CIPHER_CTX_free(static_cast<EVP_CIPHER_CTX*>(key_)); }
}

bool AesCfb8::Init(const std::vector<unsigned char>& key16)
{
    if (key16.size() != 16) { return false; }
    std::memcpy(iv_, key16.data(), 16); // key == IV == shared secret
    ready_ = true;
    return true; // cipher ctx created lazily on first Apply (needs the direction)
}

void AesCfb8::Apply(std::vector<unsigned char>& data, bool encrypt)
{
    if (!ready_) { return; }
    if (!key_) {
        EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
        if (!c || EVP_CipherInit_ex(c, EVP_aes_128_cfb8(), nullptr, iv_, iv_, encrypt ? 1 : 0) != 1) {
            if (c) { EVP_CIPHER_CTX_free(c); }
            return;
        }
        key_ = c;
    }
    EVP_CIPHER_CTX* c = static_cast<EVP_CIPHER_CTX*>(key_);
    std::vector<unsigned char> tmp(data.size());
    int outlen = 0;
    if (EVP_CipherUpdate(c, tmp.data(), &outlen, data.data(), static_cast<int>(data.size())) != 1) { return; }
    tmp.resize(static_cast<std::size_t>(outlen));
    data.swap(tmp);
}

} // namespace probecraft

#endif
