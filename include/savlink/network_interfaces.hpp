#pragma once

#include <string>
#include <vector>

namespace savlink::network
{
    struct NetworkInterface
    {
        std::string name;
        std::string ipv4_address;
        bool is_up{};
        bool is_loopback{};
    };

    // Returns one entry per IPv4 address assigned to a network interface.
    // Throws std::runtime_error if the operating system cannot enumerate interfaces.
    [[nodiscard]] std::vector<NetworkInterface> enumerate_network_interfaces();
}
