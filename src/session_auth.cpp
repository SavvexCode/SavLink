#include "savlink/session_auth.hpp"

#include <stdexcept>
#include <string_view>

namespace
{
    void append_u16(std::vector<std::uint8_t>& out, std::uint16_t value)
    {
        out.push_back(static_cast<std::uint8_t>(value >> 8));
        out.push_back(static_cast<std::uint8_t>(value));
    }

    void append_bytes(std::vector<std::uint8_t>& out,
                      std::span<const std::uint8_t> bytes)
    {
        out.insert(out.end(), bytes.begin(), bytes.end());
    }

    void append_string(std::vector<std::uint8_t>& out, const std::string& value)
    {
        if (value.empty() || value.size() > 128)
            throw std::invalid_argument("Device ID length must be between 1 and 128 bytes");
        for (const unsigned char c : value)
            if (c < 0x21 || c > 0x7e)
                throw std::invalid_argument("Device ID must contain printable ASCII without spaces");
        append_u16(out, static_cast<std::uint16_t>(value.size()));
        append_bytes(out, std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(value.data()), value.size()));
    }
}

namespace savlink::session
{
    std::vector<std::uint8_t> build_auth_transcript(
        const std::string& client_device_id,
        const std::string& server_device_id,
        std::span<const std::uint8_t> tls_exporter,
        std::span<const std::uint8_t> client_nonce,
        std::span<const std::uint8_t> server_nonce)
    {
        if (tls_exporter.size() != exporter_size)
            throw std::invalid_argument("TLS exporter must contain exactly 32 bytes");
        if (client_nonce.size() != nonce_size || server_nonce.size() != nonce_size)
            throw std::invalid_argument("Session nonces must contain exactly 32 bytes");
        if (client_device_id == server_device_id)
            throw std::invalid_argument("A device cannot authenticate a session to itself");

        constexpr std::string_view domain = "SAVLINK-SESSION-AUTH-v1";
        std::vector<std::uint8_t> transcript;
        transcript.reserve(domain.size() + 2 + 2 + 128 + 32 + 32 + 32);
        append_bytes(transcript, std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(domain.data()), domain.size()));
        transcript.push_back(0);
        append_string(transcript, client_device_id);
        append_string(transcript, server_device_id);
        append_bytes(transcript, tls_exporter);
        append_bytes(transcript, client_nonce);
        append_bytes(transcript, server_nonce);
        return transcript;
    }
}
