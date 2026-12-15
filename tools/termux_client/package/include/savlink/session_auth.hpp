#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace savlink::session
{
    inline constexpr std::size_t exporter_size = 32;
    inline constexpr std::size_t nonce_size = 32;

    // Canonical, domain-separated transcript for mutual device authentication.
    // The exporter is obtained from the established TLS connection; it must
    // never be replaced with a random value exchanged outside that connection.
    [[nodiscard]] std::vector<std::uint8_t> build_auth_transcript(
        const std::string& client_device_id,
        const std::string& server_device_id,
        std::span<const std::uint8_t> tls_exporter,
        std::span<const std::uint8_t> client_nonce,
        std::span<const std::uint8_t> server_nonce);
}
