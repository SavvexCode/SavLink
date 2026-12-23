#include "savlink/trusted_peers.hpp"
#include "savlink/state_dir.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/stat.h>
#endif

namespace
{
    std::filesystem::path trust_file_path()
    {
        return savlink::state_directory() / "trusted-peers.txt";
    }

    bool is_hex(const std::string& value, std::size_t expected)
    {
        if (value.size() != expected) return false;
        return std::all_of(value.begin(), value.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        });
    }

    bool valid_public_key(const std::string& value)
    {
        return is_hex(value, 130) && value.starts_with("04");
    }

    // Device names are stored as hex so spaces and other normal display
    // characters cannot break the whitespace-delimited registry format.
    std::string encode_name(const std::string& value)
    {
        static constexpr char digits[] = "0123456789abcdef";
        std::string encoded = "hex:";
        encoded.reserve(4 + value.size() * 2);
        for (unsigned char byte : value) {
            encoded.push_back(digits[byte >> 4]);
            encoded.push_back(digits[byte & 0x0f]);
        }
        return encoded;
    }

    std::string decode_name(const std::string& value)
    {
        if (!value.starts_with("hex:")) return value; // Existing records remain readable.
        const std::string hex = value.substr(4);
        if ((hex.size() & 1U) != 0 ||
            !std::all_of(hex.begin(), hex.end(), [](unsigned char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            }))
            throw std::runtime_error("Trusted-device name encoding is malformed");
        std::string decoded;
        decoded.reserve(hex.size() / 2);
        for (std::size_t i = 0; i < hex.size(); i += 2)
            decoded.push_back(static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
        return decoded;
    }

    std::vector<savlink::trust::TrustedPeer> read_records()
    {
        const auto trust_file = trust_file_path();
        std::vector<savlink::trust::TrustedPeer> peers;
        if (!std::filesystem::exists(trust_file)) return peers;

        std::ifstream input(trust_file);
        if (!input) throw std::runtime_error("Could not read trusted-device database");

        std::string line;
        while (std::getline(input, line))
        {
            if (line.empty()) continue;
            std::istringstream row(line);
            std::vector<std::string> fields;
            std::string field;
            while (row >> field) fields.push_back(field);

            savlink::trust::TrustedPeer peer;
            if (fields.size() == 3)
            {
                // Backward compatibility with the original fingerprint-only registry.
                peer.device_id = fields[0];
                peer.fingerprint = fields[1];
                peer.public_key_hex.clear();
                peer.name = fields[2];
            }
            else if (fields.size() == 4)
            {
                peer.device_id = fields[0];
                peer.fingerprint = fields[1];
                peer.public_key_hex = fields[2] == "-" ? "" : fields[2];
                peer.name = fields[3];
            }
            else
            {
                throw std::runtime_error("Trusted-device database is malformed; it was not overwritten");
            }

            peer.name = decode_name(peer.name);
            if (!is_hex(peer.device_id, 32) || !is_hex(peer.fingerprint, 64) ||
                (!peer.public_key_hex.empty() && !valid_public_key(peer.public_key_hex)) ||
                peer.name.empty() || peer.name.size() > 64)
                throw std::runtime_error("Trusted-device database is malformed; it was not overwritten");

            if (std::any_of(peers.begin(), peers.end(), [&](const auto& old) {
                    return old.device_id == peer.device_id;
                }))
                throw std::runtime_error("Trusted-device database contains a duplicate device ID");

            peers.push_back(std::move(peer));
        }
        if (!input.eof())
            throw std::runtime_error("Could not finish reading trusted-device database");
        return peers;
    }

    void write_records(const std::vector<savlink::trust::TrustedPeer>& peers)
    {
        const auto trust_file = trust_file_path();
        std::filesystem::create_directories(trust_file.parent_path());
        const auto temporary = trust_file.string() + ".tmp";
        {
            std::ofstream output(temporary, std::ios::trunc);
            if (!output) throw std::runtime_error("Could not write trusted-device database");
            for (const auto& peer : peers)
                output << peer.device_id << ' ' << peer.fingerprint << ' '
                       << (peer.public_key_hex.empty() ? "-" : peer.public_key_hex)
                       << ' ' << encode_name(peer.name) << '\n';
            output.flush();
            if (!output)
            {
                output.close();
                std::filesystem::remove(temporary);
                throw std::runtime_error("Could not flush trusted-device database");
            }
        }

#ifdef _WIN32
        if (!::MoveFileExW(std::filesystem::path{temporary}.c_str(), trust_file.c_str(),
                           MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        {
            const auto code = ::GetLastError();
            std::filesystem::remove(temporary);
            throw std::runtime_error("Could not atomically replace trusted-device database (Windows error " +
                                     std::to_string(code) + ")");
        }
#else
        std::error_code error;
        std::filesystem::rename(temporary, trust_file, error);
        if (error)
        {
            std::filesystem::remove(temporary);
            throw std::runtime_error("Could not commit trusted-device database: " + error.message());
        }
#endif
#ifndef _WIN32
        if (::chmod(trust_file.c_str(), S_IRUSR | S_IWUSR) != 0)
            throw std::runtime_error("Could not restrict trusted-device database permissions");
#endif
    }

    void validate_peer(const std::string& device_id,
                       const std::string& fingerprint,
                       const std::string& public_key_hex,
                       const std::string& name)
    {
        if (!is_hex(device_id, 32))
            throw std::invalid_argument("Device ID must be 32 lowercase hexadecimal characters");
        if (!is_hex(fingerprint, 64))
            throw std::invalid_argument("Fingerprint must be 64 lowercase hexadecimal characters");
        if (!public_key_hex.empty() && !valid_public_key(public_key_hex))
            throw std::invalid_argument("Public key must be a 65-byte uncompressed P-256 point in lowercase hex");
        if (name.empty() || name.size() > 64 ||
            name.find_first_of("\t\r\n") != std::string::npos)
            throw std::invalid_argument("Device name must be 1-64 characters and cannot contain tabs or line breaks");
    }
}

namespace savlink::trust
{
    std::vector<TrustedPeer> list_trusted_peers()
    {
        return read_records();
    }

    void trust_peer(const std::string& device_id,
                    const std::string& fingerprint,
                    const std::string& name)
    {
        trust_peer(device_id, fingerprint, "", name);
    }

    void trust_peer(const std::string& device_id,
                    const std::string& fingerprint,
                    const std::string& public_key_hex,
                    const std::string& name)
    {
        validate_peer(device_id, fingerprint, public_key_hex, name);
        auto peers = read_records();
        const auto existing = std::find_if(peers.begin(), peers.end(),
            [&](const TrustedPeer& peer) { return peer.device_id == device_id; });

        if (existing != peers.end())
        {
            if (existing->fingerprint != fingerprint)
                throw std::runtime_error("Device ID already has a different pinned fingerprint; refusing silent key replacement");
            if (!existing->public_key_hex.empty() && !public_key_hex.empty() &&
                existing->public_key_hex != public_key_hex)
                throw std::runtime_error("Device ID already has a different pinned public key");
            if (!public_key_hex.empty())
                existing->public_key_hex = public_key_hex; // Upgrade a legacy fingerprint-only record.
            existing->name = name;
        }
        else
        {
            peers.push_back({device_id, fingerprint, public_key_hex, name});
        }
        write_records(peers);
    }

    void untrust_peer(const std::string& device_id)
    {
        if (!is_hex(device_id, 32))
            throw std::invalid_argument("Device ID must be 32 lowercase hexadecimal characters");
        auto peers = read_records();
        const auto old_size = peers.size();
        std::erase_if(peers, [&](const TrustedPeer& peer) {
            return peer.device_id == device_id;
        });
        if (peers.size() == old_size)
            throw std::runtime_error("That device is not in the trusted-device database");
        write_records(peers);
    }
}
