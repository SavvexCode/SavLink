#include "savlink/network_interfaces.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/socket.h>

#include <array>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

namespace savlink::network
{
    std::vector<NetworkInterface> enumerate_network_interfaces()
    {
        ifaddrs* raw_addresses = nullptr;
        if (getifaddrs(&raw_addresses) == -1)
        {
            throw std::system_error(errno, std::generic_category(), "getifaddrs failed");
        }

        const auto free_addresses = [](ifaddrs* addresses)
        {
            if (addresses != nullptr)
            {
                freeifaddrs(addresses);
            }
        };
        const std::unique_ptr<ifaddrs, decltype(free_addresses)> addresses(
            raw_addresses, free_addresses);

        std::vector<NetworkInterface> interfaces;

        for (auto* current = addresses.get(); current != nullptr; current = current->ifa_next)
        {
            if (current->ifa_addr == nullptr ||
                current->ifa_addr->sa_family != AF_INET)
            {
                continue;
            }

            const auto* address =
                reinterpret_cast<const sockaddr_in*>(current->ifa_addr);

            std::array<char, INET_ADDRSTRLEN> address_text{};
            if (inet_ntop(AF_INET, &address->sin_addr,
                          address_text.data(), address_text.size()) == nullptr)
            {
                continue;
            }

            const unsigned int flags = current->ifa_flags;
            interfaces.push_back({
                current->ifa_name != nullptr ? current->ifa_name : "Unnamed adapter",
                address_text.data(),
                (flags & IFF_UP) != 0,
                (flags & IFF_LOOPBACK) != 0
            });
        }

        return interfaces;
    }
}
