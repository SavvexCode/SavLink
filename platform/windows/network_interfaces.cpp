#include "savlink/network_interfaces.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include <array>
#include <stdexcept>
#include <string>
#include <vector>

namespace savlink::network
{
    namespace
    {
        std::string to_utf8(const wchar_t* value)
        {
            if (value == nullptr || *value == L'\0') return "Unnamed adapter";

            const int required = WideCharToMultiByte(
                CP_UTF8, 0, value, -1, nullptr, 0, nullptr, nullptr);
            if (required <= 1) return "Unnamed adapter";

            std::string result(static_cast<std::size_t>(required), '\0');
            if (WideCharToMultiByte(
                    CP_UTF8, 0, value, -1, result.data(), required, nullptr, nullptr) == 0)
                return "Unnamed adapter";

            result.pop_back();
            return result;
        }

        std::string ipv4_text(const sockaddr* socket_address)
        {
            if (socket_address == nullptr || socket_address->sa_family != AF_INET) return {};

            const auto* address = reinterpret_cast<const sockaddr_in*>(socket_address);
            std::array<char, INET_ADDRSTRLEN> text{};
            if (InetNtopA(AF_INET, &address->sin_addr, text.data(), text.size()) == nullptr)
                return {};
            return text.data();
        }

        InterfaceKind classify_interface(ULONG if_type)
        {
            if (if_type == IF_TYPE_SOFTWARE_LOOPBACK) return InterfaceKind::loopback;
            if (if_type == IF_TYPE_ETHERNET_CSMACD) return InterfaceKind::ethernet;
            if (if_type == IF_TYPE_IEEE80211) return InterfaceKind::wifi;
            return InterfaceKind::other;
        }
    }

    std::vector<NetworkInterface> enumerate_network_interfaces()
    {
        ULONG buffer_size = 15'000;
        std::vector<unsigned char> buffer(buffer_size);
        constexpr ULONG flags = GAA_FLAG_INCLUDE_PREFIX |
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;

        ULONG result = GetAdaptersAddresses(
            AF_INET, flags, nullptr,
            reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &buffer_size);

        if (result == ERROR_BUFFER_OVERFLOW)
        {
            buffer.resize(buffer_size);
            result = GetAdaptersAddresses(
                AF_INET, flags, nullptr,
                reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &buffer_size);
        }

        if (result == ERROR_NO_DATA) return {};
        if (result != NO_ERROR)
            throw std::runtime_error(
                "GetAdaptersAddresses failed with Windows error " + std::to_string(result));

        std::vector<NetworkInterface> interfaces;
        const auto* adapter = reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buffer.data());

        for (; adapter != nullptr; adapter = adapter->Next)
        {
            const bool is_loopback = adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK;
            const auto kind = classify_interface(adapter->IfType);
            MIB_IF_ROW2 interface_row{};
            interface_row.InterfaceIndex = adapter->IfIndex;
            const bool is_physical =
                GetIfEntry2(&interface_row) == NO_ERROR &&
                interface_row.InterfaceAndOperStatusFlags.HardwareInterface != FALSE;
            const std::string adapter_id = adapter->AdapterName != nullptr
                ? adapter->AdapterName : "";
            const std::string gateway = ipv4_text(
                adapter->FirstGatewayAddress != nullptr
                    ? adapter->FirstGatewayAddress->Address.lpSockaddr : nullptr);

            for (auto* unicast = adapter->FirstUnicastAddress;
                 unicast != nullptr; unicast = unicast->Next)
            {
                if (unicast->Address.lpSockaddr == nullptr ||
                    unicast->Address.lpSockaddr->sa_family != AF_INET) continue;

                const std::string address = ipv4_text(unicast->Address.lpSockaddr);
                if (address.empty()) continue;

                interfaces.push_back({
                    to_utf8(adapter->FriendlyName),
                    address,
                    adapter->OperStatus == IfOperStatusUp,
                    is_loopback,
                    kind,
                    adapter_id,
                    adapter->IfIndex,
                    static_cast<std::uint8_t>(unicast->OnLinkPrefixLength),
                    gateway,
                    adapter->Dhcpv4Enabled != FALSE,
                    is_physical
                });
            }
        }

        // Add one scoped link-local IPv6 address to each already discovered adapter.
        ULONG ipv6_size = 15'000;
        std::vector<unsigned char> ipv6_buffer(ipv6_size);
        ULONG ipv6_result = GetAdaptersAddresses(
            AF_INET6, flags, nullptr,
            reinterpret_cast<IP_ADAPTER_ADDRESSES*>(ipv6_buffer.data()), &ipv6_size);
        if (ipv6_result == ERROR_BUFFER_OVERFLOW) {
            ipv6_buffer.resize(ipv6_size);
            ipv6_result = GetAdaptersAddresses(
                AF_INET6, flags, nullptr,
                reinterpret_cast<IP_ADAPTER_ADDRESSES*>(ipv6_buffer.data()), &ipv6_size);
        }
        if (ipv6_result == NO_ERROR) {
            for (auto* ipv6_adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(ipv6_buffer.data());
                 ipv6_adapter != nullptr; ipv6_adapter = ipv6_adapter->Next) {
                const std::string adapter_id = ipv6_adapter->AdapterName != nullptr
                    ? ipv6_adapter->AdapterName : "";
                for (auto* unicast = ipv6_adapter->FirstUnicastAddress;
                     unicast != nullptr; unicast = unicast->Next) {
                    if (!unicast->Address.lpSockaddr ||
                        unicast->Address.lpSockaddr->sa_family != AF_INET6) continue;
                    const auto* address6 = reinterpret_cast<const sockaddr_in6*>(unicast->Address.lpSockaddr);
                    if (!IN6_IS_ADDR_LINKLOCAL(&address6->sin6_addr)) continue;
                    char text[INET6_ADDRSTRLEN]{};
                    if (!inet_ntop(AF_INET6, &address6->sin6_addr, text, sizeof(text))) continue;
                    for (auto& item : interfaces) {
                        if (item.adapter_id == adapter_id && item.is_up && !item.is_loopback) {
                            item.ipv6_link_local = text;
                            item.ipv6_interface_index = ipv6_adapter->Ipv6IfIndex;
                            break;
                        }
                    }
                    break;
                }
            }
        }

        return interfaces;
    }
}
