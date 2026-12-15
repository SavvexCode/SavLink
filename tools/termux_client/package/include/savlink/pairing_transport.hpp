#pragma once
#include <cstdint>
#include <string_view>
namespace savlink::pairing
{
    // Loopback remains the default. LAN mode must be explicitly requested by the user.
    void run_pair_listener(std::uint16_t port, bool allow_lan = false);
    void run_pair_client(std::string_view host, std::uint16_t port, bool allow_remote = false);
}
