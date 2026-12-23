#include "savlink/device_signing.hpp"
#include "savlink/state_dir.hpp"

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <dpapi.h>
#else
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#endif

namespace
{
    std::vector<unsigned char> decode_hex(const std::string& value)
    {
        if (value.size() != 130) throw std::invalid_argument("P-256 public key must be 65-byte hex");
        auto nibble = [](char c) -> unsigned char {
            if (c >= '0' && c <= '9') return static_cast<unsigned char>(c - '0');
            if (c >= 'a' && c <= 'f') return static_cast<unsigned char>(c - 'a' + 10);
            if (c >= 'A' && c <= 'F') return static_cast<unsigned char>(c - 'A' + 10);
            throw std::invalid_argument("Public key contains non-hexadecimal characters");
        };
        std::vector<unsigned char> bytes(65);
        for (std::size_t i = 0; i < bytes.size(); ++i)
            bytes[i] = static_cast<unsigned char>((nibble(value[i * 2]) << 4) | nibble(value[i * 2 + 1]));
        if (bytes[0] != 0x04) throw std::invalid_argument("Public key is not uncompressed X9.63 format");
        return bytes;
    }

#ifdef _WIN32
    struct KeyHandles
    {
        BCRYPT_ALG_HANDLE algorithm{};
        BCRYPT_KEY_HANDLE key{};
        ~KeyHandles() { if (key) BCryptDestroyKey(key); if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0); }
        KeyHandles() = default;
        KeyHandles(const KeyHandles&) = delete;
        KeyHandles& operator=(const KeyHandles&) = delete;
        KeyHandles(KeyHandles&& other) noexcept : algorithm(other.algorithm), key(other.key) { other.algorithm = nullptr; other.key = nullptr; }
    };

    std::vector<unsigned char> load_private_blob()
    {
        std::ifstream in(savlink::state_directory() / "signing-key", std::ios::binary);
        if (!in) throw std::runtime_error("SavLink signing key is missing; initialize device identity first");
        std::vector<unsigned char> encrypted((std::istreambuf_iterator<char>(in)), {});
        DATA_BLOB input{static_cast<DWORD>(encrypted.size()), encrypted.data()}, output{};
        if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output))
            throw std::runtime_error("Could not unlock the SavLink signing key for this Windows user");
        std::vector<unsigned char> plain(output.pbData, output.pbData + output.cbData);
        SecureZeroMemory(output.pbData, output.cbData);
        LocalFree(output.pbData);
        return plain;
    }

    KeyHandles open_algorithm()
    {
        KeyHandles h;
        if (BCryptOpenAlgorithmProvider(&h.algorithm, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) < 0)
            throw std::runtime_error("Could not open Windows P-256 provider");
        return h;
    }
#else
    EVP_PKEY* load_private_key()
    {
        std::ifstream in(savlink::state_directory() / "signing-key", std::ios::binary);
        if (!in) throw std::runtime_error("SavLink signing key is missing; initialize device identity first");
        std::vector<unsigned char> der((std::istreambuf_iterator<char>(in)), {});
        const unsigned char* cursor = der.data();
        EVP_PKEY* key = d2i_AutoPrivateKey(nullptr, &cursor, static_cast<long>(der.size()));
        if (!key || cursor != der.data() + der.size()) {
            if (key) EVP_PKEY_free(key);
            throw std::runtime_error("Could not load SavLink P-256 private key");
        }
        return key;
    }

    EVP_PKEY* import_public_key(const std::vector<unsigned char>& raw)
    {
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
        if (!ctx) throw std::runtime_error("Could not create OpenSSL public-key context");
        char group[] = "prime256v1";
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                               const_cast<unsigned char*>(raw.data()), raw.size()),
            OSSL_PARAM_construct_end()
        };
        EVP_PKEY* key = nullptr;
        const bool ok = EVP_PKEY_fromdata_init(ctx) > 0 &&
                        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) > 0;
        EVP_PKEY_CTX_free(ctx);
        if (!ok || !key) throw std::runtime_error("Could not import P-256 public key");
        return key;
    }
#endif
}

namespace savlink::identity
{
    std::vector<std::uint8_t> sign_challenge(std::span<const std::uint8_t> challenge)
    {
        if (challenge.empty()) throw std::invalid_argument("Challenge cannot be empty");
#ifdef _WIN32
        auto handles = open_algorithm();
        auto private_blob = load_private_blob();
        if (BCryptImportKeyPair(handles.algorithm, nullptr, BCRYPT_ECCPRIVATE_BLOB,
                                &handles.key, private_blob.data(),
                                static_cast<ULONG>(private_blob.size()), 0) < 0) {
            SecureZeroMemory(private_blob.data(), private_blob.size());
            throw std::runtime_error("Could not import SavLink signing key");
        }
        SecureZeroMemory(private_blob.data(), private_blob.size());
        std::array<unsigned char, 32> digest{};
        BCRYPT_ALG_HANDLE hash_alg{};
        BCRYPT_HASH_HANDLE hash{};
        if (BCryptOpenAlgorithmProvider(&hash_alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
            throw std::runtime_error("Could not open SHA-256 provider");
        const auto cleanup_alg = [&] { if (hash) BCryptDestroyHash(hash); BCryptCloseAlgorithmProvider(hash_alg, 0); };
        if (BCryptCreateHash(hash_alg, &hash, nullptr, 0, nullptr, 0, 0) < 0) {
            cleanup_alg(); throw std::runtime_error("Could not create challenge hash");
        }
        NTSTATUS status = BCryptHashData(hash, const_cast<PUCHAR>(challenge.data()),
                                         static_cast<ULONG>(challenge.size()), 0);
        if (status >= 0) status = BCryptFinishHash(hash, digest.data(), 32, 0);
        cleanup_alg();
        if (status < 0) throw std::runtime_error("Could not hash pairing challenge");
        std::vector<std::uint8_t> signature(64);
        ULONG written = 0;
        if (BCryptSignHash(handles.key, nullptr, digest.data(), 32, signature.data(), 64, &written, 0) < 0 || written != 64)
            throw std::runtime_error("Could not sign pairing challenge");
        return signature;
#else
        EVP_PKEY* key = load_private_key();
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (!ctx) { EVP_PKEY_free(key); throw std::runtime_error("Could not create signing context"); }
        std::size_t der_size = 0;
        bool ok = EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, key) > 0 &&
                  EVP_DigestSignUpdate(ctx, challenge.data(), challenge.size()) > 0 &&
                  EVP_DigestSignFinal(ctx, nullptr, &der_size) > 0;
        std::vector<unsigned char> der(der_size);
        if (ok) ok = EVP_DigestSignFinal(ctx, der.data(), &der_size) > 0;
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(key);
        if (!ok) throw std::runtime_error("Could not sign pairing challenge");
        const unsigned char* cursor = der.data();
        ECDSA_SIG* parsed = d2i_ECDSA_SIG(nullptr, &cursor, static_cast<long>(der_size));
        if (!parsed) throw std::runtime_error("Could not encode ECDSA signature");
        const BIGNUM *r{}, *s{};
        ECDSA_SIG_get0(parsed, &r, &s);
        std::vector<std::uint8_t> raw(64);
        ok = BN_bn2binpad(r, raw.data(), 32) == 32 && BN_bn2binpad(s, raw.data() + 32, 32) == 32;
        ECDSA_SIG_free(parsed);
        if (!ok) throw std::runtime_error("Could not normalize ECDSA signature");
        return raw;
#endif
    }

    bool verify_signature(const std::string& public_key_hex,
                          std::span<const std::uint8_t> challenge,
                          std::span<const std::uint8_t> signature)
    {
        if (challenge.empty() || signature.size() != 64) return false;
        const auto raw = decode_hex(public_key_hex);
#ifdef _WIN32
        auto handles = open_algorithm();
        std::vector<unsigned char> blob(sizeof(BCRYPT_ECCKEY_BLOB) + 64);
        auto* key_header = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
        key_header->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
        key_header->cbKey = 32;
        std::copy(raw.begin() + 1, raw.end(), blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB));
        if (BCryptImportKeyPair(handles.algorithm, nullptr, BCRYPT_ECCPUBLIC_BLOB,
                                &handles.key, blob.data(), static_cast<ULONG>(blob.size()), 0) < 0)
            return false;
        std::array<unsigned char, 32> digest{};
        BCRYPT_ALG_HANDLE hash_alg{}; BCRYPT_HASH_HANDLE hash{};
        if (BCryptOpenAlgorithmProvider(&hash_alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return false;
        auto cleanup = [&] { if (hash) BCryptDestroyHash(hash); BCryptCloseAlgorithmProvider(hash_alg, 0); };
        if (BCryptCreateHash(hash_alg, &hash, nullptr, 0, nullptr, 0, 0) < 0) { cleanup(); return false; }
        NTSTATUS status = BCryptHashData(hash, const_cast<PUCHAR>(challenge.data()), static_cast<ULONG>(challenge.size()), 0);
        if (status >= 0) status = BCryptFinishHash(hash, digest.data(), 32, 0);
        cleanup();
        return status >= 0 && BCryptVerifySignature(handles.key, nullptr, digest.data(), 32,
            const_cast<PUCHAR>(signature.data()), 64, 0) >= 0;
#else
        EVP_PKEY* key = import_public_key(raw);
        ECDSA_SIG* parsed = ECDSA_SIG_new();
        if (!parsed) { EVP_PKEY_free(key); return false; }
        BIGNUM* r = BN_bin2bn(signature.data(), 32, nullptr);
        BIGNUM* s = BN_bin2bn(signature.data() + 32, 32, nullptr);
        if (!r || !s || ECDSA_SIG_set0(parsed, r, s) != 1) {
            BN_free(r); BN_free(s); ECDSA_SIG_free(parsed); EVP_PKEY_free(key); return false;
        }
        const int der_size = i2d_ECDSA_SIG(parsed, nullptr);
        std::vector<unsigned char> der(static_cast<std::size_t>(der_size));
        unsigned char* cursor = der.data();
        i2d_ECDSA_SIG(parsed, &cursor);
        ECDSA_SIG_free(parsed);
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        const bool valid = ctx && EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, key) > 0 &&
            EVP_DigestVerifyUpdate(ctx, challenge.data(), challenge.size()) > 0 &&
            EVP_DigestVerifyFinal(ctx, der.data(), der.size()) == 1;
        if (ctx) EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(key);
        return valid;
#endif
    }
}
