#include "savlink/session_auth.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>

namespace
{
    void require(bool condition, const char* message)
    {
        if (!condition) throw std::runtime_error(message);
    }

    template <typename F>
    void require_throws(F&& fn, const char* message)
    {
        try { fn(); }
        catch (const std::invalid_argument&) { return; }
        throw std::runtime_error(message);
    }
}

int main()
{
    try
    {
        std::array<std::uint8_t, 32> exporter{};
        std::array<std::uint8_t, 32> client_nonce{};
        std::array<std::uint8_t, 32> server_nonce{};
        for (std::size_t i = 0; i < 32; ++i) {
            exporter[i] = static_cast<std::uint8_t>(i + 1);
            client_nonce[i] = static_cast<std::uint8_t>(i + 33);
            server_nonce[i] = static_cast<std::uint8_t>(i + 65);
        }

        const auto baseline = savlink::session::build_auth_transcript(
            "client-device", "server-device", exporter, client_nonce, server_nonce);
        const auto repeated = savlink::session::build_auth_transcript(
            "client-device", "server-device", exporter, client_nonce, server_nonce);
        require(baseline == repeated, "Transcript must be deterministic");

        auto changed_exporter = exporter;
        changed_exporter[0] ^= 0x80;
        const auto other_session = savlink::session::build_auth_transcript(
            "client-device", "server-device", changed_exporter, client_nonce, server_nonce);
        require(baseline != other_session, "Transcript must bind to the TLS exporter");

        auto changed_client_nonce = client_nonce;
        changed_client_nonce[0] ^= 0x01;
        const auto other_client_nonce = savlink::session::build_auth_transcript(
            "client-device", "server-device", exporter, changed_client_nonce, server_nonce);
        require(baseline != other_client_nonce, "Transcript must bind to client nonce");

        const auto other_roles = savlink::session::build_auth_transcript(
            "server-device", "client-device", exporter, client_nonce, server_nonce);
        require(baseline != other_roles, "Transcript must bind client/server roles");

        require_throws([&] {
            (void)savlink::session::build_auth_transcript(
                "same", "same", exporter, client_nonce, server_nonce);
        }, "Self-authentication must be rejected");

        std::array<std::uint8_t, 31> short_exporter{};
        require_throws([&] {
            (void)savlink::session::build_auth_transcript(
                "client", "server", short_exporter, client_nonce, server_nonce);
        }, "Short exporter must be rejected");

        std::array<std::uint8_t, 31> short_nonce{};
        require_throws([&] {
            (void)savlink::session::build_auth_transcript(
                "client", "server", exporter, short_nonce, server_nonce);
        }, "Short nonce must be rejected");

        require_throws([&] {
            (void)savlink::session::build_auth_transcript(
                "client device", "server", exporter, client_nonce, server_nonce);
        }, "Malformed device ID must be rejected");

        std::cout << "Session-auth transcript tests: PASS\n";
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << "Session-auth test failed: " << error.what() << '\n';
        return 1;
    }
}
