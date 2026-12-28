#pragma once

#include <cstdint>
#include <stop_token>
#include <string>

namespace savlink::network
{
    struct DiscoveredPeer
    {
        std::string device_id;
        std::string name;
        std::string ipv4_address;
        std::string ipv6_address;
        std::uint32_t ipv6_scope_id{};
        std::uint16_t tcp_port{};
    };

    // Listens for SavLink peer announcements for a bounded time. Does not advertise a service.
    // Discovery is unauthenticated; a discovered peer must still be paired securely.
    void run_discovery(unsigned int duration_seconds);

    // Periodically announces this device and its active TCP service endpoint until stopped.
    // Used by LAN share and pairing listeners so peers can discover them.
    void announce_presence(std::uint16_t tcp_port, std::stop_token stop);

    // Wait indefinitely for one exact peer ID. The caller must verify trust before use.
    [[nodiscard]] DiscoveredPeer wait_for_peer(const std::string& device_id);
}
