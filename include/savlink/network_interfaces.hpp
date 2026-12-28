#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace savlink::network
{
    enum class InterfaceKind
    {
        unknown,
        ethernet,
        wifi,
        loopback,
        other
    };

    struct NetworkInterface
    {
        std::string name;
        std::string ipv4_address;
        bool is_up{};
        bool is_loopback{};

        // Additional adapter metadata used by direct-Ethernet diagnostics.
        // Defaults preserve existing aggregate initializers and LAN callers.
        InterfaceKind kind{InterfaceKind::unknown};
        std::string adapter_id;
        std::uint32_t interface_index{};
        std::uint8_t subnet_prefix_length{};
        std::string gateway_address;
        bool dhcp_enabled{};
        bool is_physical{};

        // Optional IPv6 link-local endpoint for scoped direct-adapter discovery.
        std::string ipv6_link_local;
        std::uint32_t ipv6_interface_index{};
    };

    // Returns one entry per IPv4 address assigned to a network interface.
    // Throws std::runtime_error if the operating system cannot enumerate interfaces.
    [[nodiscard]] std::vector<NetworkInterface> enumerate_network_interfaces();
}
