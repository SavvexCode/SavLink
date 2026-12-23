#include "savlink/device_identity.hpp"
#include "savlink/state_dir.hpp"

#include <array>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <dpapi.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#endif

namespace
{
    constexpr char hex_digits[] = "0123456789abcdef";

    std::string to_hex(const unsigned char* bytes, std::size_t size)
    {
        std::string result;
        result.reserve(size * 2);
        for (std::size_t i = 0; i < size; ++i)
        {
            result.push_back(hex_digits[(bytes[i] >> 4) & 0x0f]);
            result.push_back(hex_digits[bytes[i] & 0x0f]);
        }
        return result;
    }

    std::string make_device_id()
    {
        std::array<unsigned char, 16> bytes{};
#ifdef _WIN32
        const NTSTATUS status = BCryptGenRandom(
            nullptr, bytes.data(), static_cast<ULONG>(bytes.size()),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (status < 0)
            throw std::runtime_error("Windows system random generator failed");
#else
        std::size_t offset = 0;
        while (offset < bytes.size())
        {
            const auto count = getrandom(bytes.data() + offset, bytes.size() - offset, 0);
            if (count < 0)
            {
                if (errno == EINTR)
                    continue;
                throw std::runtime_error("Linux system random generator failed");
            }
            offset += static_cast<std::size_t>(count);
        }
#endif
        bytes[6] = static_cast<unsigned char>((bytes[6] & 0x0f) | 0x40);
        bytes[8] = static_cast<unsigned char>((bytes[8] & 0x3f) | 0x80);
        return to_hex(bytes.data(), bytes.size());
    }

    bool valid_device_id(const std::string& value)
    {
        if (value.size() != 32)
            return false;
        for (const char c : value)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                return false;
        }
        return true;
    }

    std::string read_device_id(const std::filesystem::path& path)
    {
        std::ifstream input(path);
        std::string id;
        std::string extra;
        if (!(input >> id) || (input >> extra) || !valid_device_id(id))
            throw std::runtime_error(
                "The saved SavLink device identity is invalid. It was not overwritten.");
        return id;
    }

    void write_file_atomically(const std::filesystem::path& final_path,
                               const std::vector<unsigned char>& bytes)
    {
        const auto temporary_path = final_path.string() + ".tmp";
        {
            std::ofstream output(temporary_path, std::ios::binary | std::ios::trunc);
            if (!output)
                throw std::runtime_error("Could not create identity key file");
            output.write(reinterpret_cast<const char*>(bytes.data()),
                         static_cast<std::streamsize>(bytes.size()));
            output.flush();
            if (!output)
            {
                output.close();
                std::filesystem::remove(temporary_path);
                throw std::runtime_error("Could not write identity key file");
            }
        }
        std::error_code error;
        std::filesystem::rename(temporary_path, final_path, error);
        if (error)
        {
            std::filesystem::remove(temporary_path);
            throw std::runtime_error("Could not commit identity key file: " + error.message());
        }
#ifndef _WIN32
        if (::chmod(final_path.c_str(), S_IRUSR | S_IWUSR) != 0)
            throw std::runtime_error("Could not restrict identity private-key file permissions");
#endif
    }

#ifdef _WIN32
    std::vector<unsigned char> protect_private_key(const std::vector<unsigned char>& plain)
    {
        DATA_BLOB input{static_cast<DWORD>(plain.size()),
                        const_cast<BYTE*>(plain.data())};
        DATA_BLOB output{};
        if (!CryptProtectData(&input, L"SavLink device signing key", nullptr,
                              nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output))
            throw std::runtime_error("Windows could not protect the SavLink private key");
        std::vector<unsigned char> result(output.pbData, output.pbData + output.cbData);
        LocalFree(output.pbData);
        return result;
    }

    std::vector<unsigned char> unprotect_private_key(const std::vector<unsigned char>& encrypted)
    {
        DATA_BLOB input{static_cast<DWORD>(encrypted.size()),
                        const_cast<BYTE*>(encrypted.data())};
        DATA_BLOB output{};
        if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr,
                                CRYPTPROTECT_UI_FORBIDDEN, &output))
            throw std::runtime_error(
                "Windows could not decrypt the SavLink private key for this user account");
        std::vector<unsigned char> result(output.pbData, output.pbData + output.cbData);
        SecureZeroMemory(output.pbData, output.cbData);
        LocalFree(output.pbData);
        return result;
    }

    struct CngKey
    {
        BCRYPT_ALG_HANDLE algorithm{};
        BCRYPT_KEY_HANDLE key{};

        ~CngKey()
        {
            if (key) BCryptDestroyKey(key);
            if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
        }
        CngKey() = default;
        CngKey(const CngKey&) = delete;
        CngKey& operator=(const CngKey&) = delete;
    };

    savlink::identity::DeviceIdentity create_or_load_signing_key(const std::filesystem::path& key_path)
    {
        CngKey key;
        if (BCryptOpenAlgorithmProvider(&key.algorithm, BCRYPT_ECDSA_P256_ALGORITHM,
                                        nullptr, 0) < 0)
            throw std::runtime_error("Could not open Windows P-256 signing provider");

        std::vector<unsigned char> private_blob;
        if (std::filesystem::exists(key_path))
        {
            std::ifstream input(key_path, std::ios::binary);
            std::vector<unsigned char> encrypted(
                (std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
            if (!input.eof() && input.fail())
                throw std::runtime_error("Could not read saved signing key");
            private_blob = unprotect_private_key(encrypted);
            if (BCryptImportKeyPair(key.algorithm, nullptr, BCRYPT_ECCPRIVATE_BLOB,
                                    &key.key, private_blob.data(),
                                    static_cast<ULONG>(private_blob.size()), 0) < 0)
                throw std::runtime_error("Saved P-256 signing key is invalid");
        }
        else
        {
            if (BCryptGenerateKeyPair(key.algorithm, &key.key, 256, 0) < 0 ||
                BCryptFinalizeKeyPair(key.key, 0) < 0)
                throw std::runtime_error("Could not generate P-256 signing key");

            ULONG private_size = 0;
            if (BCryptExportKey(key.key, nullptr, BCRYPT_ECCPRIVATE_BLOB,
                                nullptr, 0, &private_size, 0) < 0)
                throw std::runtime_error("Could not size P-256 private key export");
            private_blob.resize(private_size);
            if (BCryptExportKey(key.key, nullptr, BCRYPT_ECCPRIVATE_BLOB,
                                private_blob.data(), private_size, &private_size, 0) < 0)
                throw std::runtime_error("Could not export P-256 private key");

            const auto protected_blob = protect_private_key(private_blob);
            write_file_atomically(key_path, protected_blob);
            SecureZeroMemory(private_blob.data(), private_blob.size());
        }

        ULONG public_size = 0;
        if (BCryptExportKey(key.key, nullptr, BCRYPT_ECCPUBLIC_BLOB,
                            nullptr, 0, &public_size, 0) < 0)
            throw std::runtime_error("Could not size P-256 public key export");
        std::vector<unsigned char> public_blob(public_size);
        if (BCryptExportKey(key.key, nullptr, BCRYPT_ECCPUBLIC_BLOB,
                            public_blob.data(), public_size, &public_size, 0) < 0)
            throw std::runtime_error("Could not export P-256 public key");

        constexpr std::size_t header_size = sizeof(BCRYPT_ECCKEY_BLOB);
        if (public_blob.size() != header_size + 64)
            throw std::runtime_error("Unexpected P-256 public key size");

        std::vector<unsigned char> public_key;
        public_key.reserve(65);
        public_key.push_back(0x04); // X9.63 uncompressed point
        public_key.insert(public_key.end(), public_blob.begin() + header_size,
                          public_blob.end());

        std::array<unsigned char, 32> digest{};
        BCRYPT_ALG_HANDLE hash_algorithm{};
        if (BCryptOpenAlgorithmProvider(&hash_algorithm, BCRYPT_SHA256_ALGORITHM,
                                        nullptr, 0) < 0)
            throw std::runtime_error("Could not open SHA-256 provider");
        BCRYPT_HASH_HANDLE hash{};
        const NTSTATUS create_hash = BCryptCreateHash(
            hash_algorithm, &hash, nullptr, 0, nullptr, 0, 0);
        if (create_hash < 0)
        {
            BCryptCloseAlgorithmProvider(hash_algorithm, 0);
            throw std::runtime_error("Could not create SHA-256 hash");
        }
        const NTSTATUS hash_result = BCryptHashData(
            hash, public_key.data(), static_cast<ULONG>(public_key.size()), 0);
        const NTSTATUS finish_result = hash_result < 0 ? hash_result :
            BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0);
        BCryptDestroyHash(hash);
        BCryptCloseAlgorithmProvider(hash_algorithm, 0);
        if (finish_result < 0)
            throw std::runtime_error("Could not fingerprint P-256 public key");

        return {{}, to_hex(public_key.data(), public_key.size()),
                to_hex(digest.data(), digest.size())};
    }
#else
    savlink::identity::DeviceIdentity create_or_load_signing_key(const std::filesystem::path& key_path)
    {
        EVP_PKEY* raw_key = nullptr;
        if (std::filesystem::exists(key_path))
        {
            std::ifstream input(key_path, std::ios::binary);
            std::vector<unsigned char> der(
                (std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
            const unsigned char* cursor = der.data();
            raw_key = d2i_AutoPrivateKey(nullptr, &cursor, static_cast<long>(der.size()));
            if (!raw_key || cursor != der.data() + der.size())
            {
                if (raw_key) EVP_PKEY_free(raw_key);
                throw std::runtime_error("Saved P-256 signing key is invalid");
            }
        }
        else
        {
            EVP_PKEY_CTX* context = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
            if (!context)
                throw std::runtime_error("Could not create OpenSSL EC key context");

            char group_name[] = "prime256v1";
            OSSL_PARAM parameters[] = {
                OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group_name, 0),
                OSSL_PARAM_construct_end()
            };
            EVP_PKEY* generated = nullptr;
            const bool ok = EVP_PKEY_keygen_init(context) > 0 &&
                            EVP_PKEY_CTX_set_params(context, parameters) > 0 &&
                            EVP_PKEY_generate(context, &generated) > 0;
            EVP_PKEY_CTX_free(context);
            if (!ok || !generated)
                throw std::runtime_error("Could not generate P-256 signing key");
            raw_key = generated;

            const int der_size = i2d_PrivateKey(raw_key, nullptr);
            if (der_size <= 0)
            {
                EVP_PKEY_free(raw_key);
                throw std::runtime_error("Could not encode P-256 private key");
            }
            std::vector<unsigned char> der(static_cast<std::size_t>(der_size));
            unsigned char* cursor = der.data();
            if (i2d_PrivateKey(raw_key, &cursor) != der_size)
            {
                EVP_PKEY_free(raw_key);
                throw std::runtime_error("Could not serialize P-256 private key");
            }
            write_file_atomically(key_path, der);
        }

        std::array<unsigned char, 65> public_key{};
        std::size_t public_size = 0;
        if (EVP_PKEY_get_octet_string_param(raw_key, OSSL_PKEY_PARAM_PUB_KEY,
                                            public_key.data(), public_key.size(),
                                            &public_size) <= 0 ||
            public_size != public_key.size())
        {
            EVP_PKEY_free(raw_key);
            throw std::runtime_error("Could not export P-256 public key");
        }

        std::array<unsigned char, 32> digest{};
        unsigned int digest_size = 0;
        if (EVP_Digest(public_key.data(), public_size, digest.data(), &digest_size,
                       EVP_sha256(), nullptr) <= 0 || digest_size != digest.size())
        {
            EVP_PKEY_free(raw_key);
            throw std::runtime_error("Could not fingerprint P-256 public key");
        }
        EVP_PKEY_free(raw_key);
        return {{}, to_hex(public_key.data(), public_size),
                to_hex(digest.data(), digest.size())};
    }
#endif

    std::string read_or_create_id(const std::filesystem::path& path)
    {
        if (std::filesystem::exists(path))
            return read_device_id(path);
        const auto id = make_device_id();
        const std::vector<unsigned char> bytes(id.begin(), id.end());
        write_file_atomically(path, bytes);
        return id;
    }
}

namespace savlink::identity
{
    DeviceIdentity load_or_create_identity()
    {
        // Development identity remains project-local; packaged builds will use OS app-data.
        const std::filesystem::path directory = savlink::state_directory();
        std::filesystem::create_directories(directory);

        DeviceIdentity identity;
        identity.device_id = read_or_create_id(directory / "device-id");
        auto key_identity = create_or_load_signing_key(directory / "signing-key");
        identity.signing_public_key_hex = std::move(key_identity.signing_public_key_hex);
        identity.signing_key_fingerprint = std::move(key_identity.signing_key_fingerprint);
        return identity;
    }

    std::string load_or_create_device_id()
    {
        return load_or_create_identity().device_id;
    }
}
