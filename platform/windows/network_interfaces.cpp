#include "savlink/network_interfaces.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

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
            if (value == nullptr || *value == L'\0')
            {
                return "Unnamed adapter";
            }

            const int required = WideCharToMultiByte(
                CP_UTF8, 0, value, -1, nullptr, 0, nullptr, nullptr);

            if (required <= 1)
            {
                return "Unnamed adapter";
            }

            std::string result(static_cast<std::size_t>(required), '\0');
            if (WideCharToMultiByte(
                    CP_UTF8, 0, value, -1, result.data(), required, nullptr, nullptr) == 0)
            {
                return "Unnamed adapter";
            }

            result.pop_back();
            return result;
        }
    }

    std::vector<NetworkInterface> enumerate_network_interfaces()
    {
        ULONG buffer_size = 15'000;
        std::vector<unsigned char> buffer(buffer_size);

        ULONG result = GetAdaptersAddresses(
            AF_INET,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr,
            reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()),
            &buffer_size);

        if (result == ERROR_BUFFER_OVERFLOW)
        {
            buffer.resize(buffer_size);
            result = GetAdaptersAddresses(
                AF_INET,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                nullptr,
                reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()),
                &buffer_size);
        }

        if (result == ERROR_NO_DATA)
        {
            return {};
        }

        if (result != NO_ERROR)
        {
            throw std::runtime_error(
                "GetAdaptersAddresses failed with Windows error " + std::to_string(result));
        }

        std::vector<NetworkInterface> interfaces;
        const auto* adapter =
            reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buffer.data());

        for (; adapter != nullptr; adapter = adapter->Next)
        {
            const bool is_loopback = adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK;

            for (auto* unicast = adapter->FirstUnicastAddress;
                 unicast != nullptr;
                 unicast = unicast->Next)
            {
                if (unicast->Address.lpSockaddr == nullptr ||
                    unicast->Address.lpSockaddr->sa_family != AF_INET)
                {
                    continue;
                }

                const auto* address =
                    reinterpret_cast<const sockaddr_in*>(unicast->Address.lpSockaddr);

                std::array<char, INET_ADDRSTRLEN> address_text{};
                if (InetNtopA(AF_INET, &address->sin_addr,
                              address_text.data(), address_text.size()) == nullptr)
                {
                    continue;
                }

                interfaces.push_back({
                    to_utf8(adapter->FriendlyName),
                    address_text.data(),
                    adapter->OperStatus == IfOperStatusUp,
                    is_loopback
                });
            }
        }

        return interfaces;
    }
}
