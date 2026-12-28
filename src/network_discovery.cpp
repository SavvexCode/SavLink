#include "savlink/network_discovery.hpp"
#include "savlink/network_interfaces.hpp"
#include "savlink/device_identity.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#endif

namespace
{
    constexpr char multicast_address[] = "239.255.42.99";
    constexpr unsigned short discovery_port = 45821;
    constexpr auto announce_interval = std::chrono::seconds{2};
    constexpr std::size_t max_packet_size = 512;

#ifdef _WIN32
    using Socket = SOCKET;
    constexpr Socket invalid_socket = INVALID_SOCKET;
    void close_socket(Socket socket) { closesocket(socket); }
#else
    using Socket = int;
    constexpr Socket invalid_socket = -1;
    void close_socket(Socket socket) { close(socket); }
#endif

    class SocketRuntime
    {
    public:
        SocketRuntime()
        {
#ifdef _WIN32
            WSADATA data{};
            const int result = WSAStartup(MAKEWORD(2, 2), &data);
            if (result != 0)
                throw std::runtime_error("WSAStartup failed with code " + std::to_string(result));
#endif
        }

        ~SocketRuntime()
        {
#ifdef _WIN32
            WSACleanup();
#endif
        }

        SocketRuntime(const SocketRuntime&) = delete;
        SocketRuntime& operator=(const SocketRuntime&) = delete;
    };

    class SocketHandle
    {
    public:
        explicit SocketHandle(Socket socket) : socket_(socket)
        {
            if (socket_ == invalid_socket)
                throw std::runtime_error("Could not create UDP discovery socket");
        }

        ~SocketHandle()
        {
            if (socket_ != invalid_socket)
                close_socket(socket_);
        }

        SocketHandle(const SocketHandle&) = delete;
        SocketHandle& operator=(const SocketHandle&) = delete;

        [[nodiscard]] Socket get() const { return socket_; }

    private:
        Socket socket_;
    };

    struct DiscoveryInterface
    {
        std::string name;
        std::string address_text;
        in_addr address{};
        std::string ipv6_link_local;
        std::uint32_t ipv6_interface_index{};
    };

    std::vector<DiscoveryInterface> active_discovery_interfaces()
    {
        std::vector<DiscoveryInterface> result;

        for (const auto& interface : savlink::network::enumerate_network_interfaces())
        {
            if (!interface.is_up || interface.is_loopback)
                continue;

            DiscoveryInterface candidate;
            candidate.name = interface.name;
            candidate.address_text = interface.ipv4_address;
            candidate.ipv6_link_local = interface.ipv6_link_local;
            candidate.ipv6_interface_index = interface.ipv6_interface_index;

            if (inet_pton(AF_INET, candidate.address_text.c_str(), &candidate.address) == 1)
                result.push_back(std::move(candidate));
        }

        // An Ethernet adapter may become usable after this process starts (for example,
        // when APIPA assigns 169.254.x.x). Callers refresh this list while running.
        return result;
    }

    std::string local_host_name()
    {
        std::array<char, 256> buffer{};
#ifdef _WIN32
        const int result = gethostname(buffer.data(), static_cast<int>(buffer.size()));
#else
        const int result = gethostname(buffer.data(), buffer.size());
#endif
        if (result != 0)
            return "unknown-device";

        std::string name{buffer.data()};
        for (char& character : name)
        {
            if (character == '|' || character == '\n' || character == '\r')
                character = '_';
        }
        return name.empty() ? "unknown-device" : name;
    }

    bool is_valid_announcement(std::string_view packet, std::string_view own_id,
                               std::string& peer_id, std::string& peer_name,
                               std::string& peer_port)
    {
        constexpr std::string_view prefix = "SAVLINK/1|";
        if (!packet.starts_with(prefix))
            return false;

        const auto first = packet.find('|', prefix.size());
        if (first == std::string_view::npos)
            return false;
        const auto second = packet.find('|', first + 1);
        if (second == std::string_view::npos)
            return false;
        if (packet.find('|', second + 1) != std::string_view::npos)
            return false;

        peer_id = packet.substr(prefix.size(), first - prefix.size());
        peer_name = packet.substr(first + 1, second - first - 1);
        peer_port = packet.substr(second + 1);

        if (peer_id.size() != 32 || peer_name.empty() || peer_port.empty() ||
            !std::all_of(peer_port.begin(), peer_port.end(), [](unsigned char c) { return c >= '0' && c <= '9'; }))
            return false;
        try
        {
            const auto port = std::stoul(std::string{peer_port});
            if (port == 0 || port > 65535)
                return false;
        }
        catch (...)
        {
            return false;
        }

        return peer_id != own_id;
    }

    void configure_socket(Socket socket)
    {
        const int reuse = 1;
        if (setsockopt(socket, SOL_SOCKET, SO_REUSEADDR,
                       reinterpret_cast<const char*>(&reuse), sizeof(reuse)) != 0)
            throw std::runtime_error("Could not enable UDP address reuse");

        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_port = htons(discovery_port);
        local.sin_addr.s_addr = htonl(INADDR_ANY);

        if (bind(socket, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0)
            throw std::runtime_error("Could not bind UDP discovery port 45821");

        const unsigned char ttl = 1;
        const unsigned char loopback = 1;
        if (setsockopt(socket, IPPROTO_IP, IP_MULTICAST_TTL,
                       reinterpret_cast<const char*>(&ttl), sizeof(ttl)) != 0)
            throw std::runtime_error("Could not set multicast TTL");
        if (setsockopt(socket, IPPROTO_IP, IP_MULTICAST_LOOP,
                       reinterpret_cast<const char*>(&loopback), sizeof(loopback)) != 0)
            throw std::runtime_error("Could not enable local multicast loopback");
    }

    std::vector<DiscoveryInterface> refresh_interface_memberships(
        Socket socket, const sockaddr_in& group,
        std::unordered_map<std::string, DiscoveryInterface>& joined)
    {
        auto current = active_discovery_interfaces();
        std::unordered_map<std::string, DiscoveryInterface> current_by_address;
        for (const auto& interface : current)
            current_by_address.emplace(interface.address_text, interface);

        for (auto it = joined.begin(); it != joined.end();)
        {
            if (current_by_address.contains(it->first)) { ++it; continue; }
            ip_mreq membership{};
            membership.imr_multiaddr = group.sin_addr;
            membership.imr_interface = it->second.address;
            (void)setsockopt(socket, IPPROTO_IP, IP_DROP_MEMBERSHIP,
                reinterpret_cast<const char*>(&membership), sizeof(membership));
            it = joined.erase(it);
        }

        for (const auto& [address, interface] : current_by_address)
        {
            if (joined.contains(address)) continue;
            ip_mreq membership{};
            membership.imr_multiaddr = group.sin_addr;
            membership.imr_interface = interface.address;
            if (setsockopt(socket, IPPROTO_IP, IP_ADD_MEMBERSHIP,
                reinterpret_cast<const char*>(&membership), sizeof(membership)) == 0)
                joined.emplace(address, interface);
            else
                std::cerr << "Warning: could not join SavLink multicast on "
                          << interface.name << " (" << interface.address_text << ").\n";
        }
        return current;
    }
}

namespace savlink::network
{
    void run_discovery(unsigned int duration_seconds)
    {
        if (duration_seconds == 0 || duration_seconds > 300)
            throw std::invalid_argument("Discovery duration must be between 1 and 300 seconds");

        SocketRuntime runtime;
        std::vector<DiscoveryInterface> interfaces;
        std::unordered_map<std::string, DiscoveryInterface> joined_interfaces;
        SocketHandle socket{::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)};

        sockaddr_in group{};
        group.sin_family = AF_INET;
        group.sin_port = htons(discovery_port);
        if (inet_pton(AF_INET, multicast_address, &group.sin_addr) != 1)
            throw std::runtime_error("Invalid SavLink multicast address");

        configure_socket(socket.get());

        const auto device_identity = savlink::identity::load_or_create_identity();
        const std::string& instance_id = device_identity.device_id;
        const std::string host_name = local_host_name();

        std::cout << "SavLink discovery active for " << duration_seconds << " seconds.\n";
        std::cout << "Device: " << host_name << "\n";
        std::cout << "Persistent device ID: " << instance_id << "\n";
        std::cout << "Signing-key fingerprint (SHA-256): "
                  << device_identity.signing_key_fingerprint << "\n";
        std::cout << "Discovery group: " << multicast_address << ':' << discovery_port << "\n";
        std::cout << "Multicast interfaces are refreshed dynamically while running.\n";

        const auto end_time = std::chrono::steady_clock::now()
                            + std::chrono::seconds{duration_seconds};
        auto next_interface_refresh = (std::chrono::steady_clock::time_point::min)();
        std::unordered_map<std::string, std::string> discovered_peers;

        while (std::chrono::steady_clock::now() < end_time)
        {
            const auto now = std::chrono::steady_clock::now();
            if (now >= next_interface_refresh)
            {
                interfaces = refresh_interface_memberships(socket.get(), group, joined_interfaces);
                next_interface_refresh = now + std::chrono::seconds{1};
            }

            fd_set read_set;
            FD_ZERO(&read_set);
            FD_SET(socket.get(), &read_set);
            timeval timeout{};
            timeout.tv_sec = 0;
            timeout.tv_usec = 250000;

#ifdef _WIN32
            const int ready = select(0, &read_set, nullptr, nullptr, &timeout);
#else
            const int ready = select(socket.get() + 1, &read_set, nullptr, nullptr, &timeout);
#endif
            if (ready > 0 && FD_ISSET(socket.get(), &read_set))
            {
                std::array<char, max_packet_size> buffer{};
                sockaddr_in sender{};
#ifdef _WIN32
                int sender_length = sizeof(sender);
#else
                socklen_t sender_length = sizeof(sender);
#endif
                const int received = recvfrom(socket.get(), buffer.data(),
                                              static_cast<int>(buffer.size()), 0,
                                              reinterpret_cast<sockaddr*>(&sender),
                                              &sender_length);
                if (received <= 0)
                    continue;

                std::string peer_id;
                std::string peer_name;
                std::string peer_port;
                const std::string_view packet{buffer.data(), static_cast<std::size_t>(received)};
                if (is_valid_announcement(packet, instance_id, peer_id, peer_name, peer_port))
                {
                    std::array<char, INET_ADDRSTRLEN> address{};
                    if (inet_ntop(AF_INET, &sender.sin_addr, address.data(),
                                  static_cast<socklen_t>(address.size())) == nullptr)
                        continue;

                    const std::string endpoint = std::string{address.data()} + ":" + peer_port;
                    const auto [peer, is_new] = discovered_peers.emplace(peer_id, endpoint);
                    if (is_new)
                    {
                        std::cout << "Peer discovered: " << peer_name
                                  << " (device ID: " << peer_id << ") at " << endpoint << "\n";
                    }
                    else if (peer->second != endpoint)
                    {
                        peer->second = endpoint;
                        std::cout << "Peer endpoint changed: " << peer_name
                                  << " is now at " << endpoint << "\n";
                    }
                }
            }
        }

        std::cout << "Discovery finished. No files were accessed or transferred.\n";
    }

    void announce_presence(std::uint16_t tcp_port, std::stop_token stop)
    {
        if (tcp_port == 0)
            throw std::invalid_argument("Share service TCP port must be between 1 and 65535");

        SocketRuntime runtime;
        SocketHandle socket{::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)};
        sockaddr_in group{};
        group.sin_family = AF_INET;
        group.sin_port = htons(discovery_port);
        if (inet_pton(AF_INET, multicast_address, &group.sin_addr) != 1)
            throw std::runtime_error("Invalid SavLink multicast address");

        const unsigned char ttl = 1;
        if (setsockopt(socket.get(), IPPROTO_IP, IP_MULTICAST_TTL,
            reinterpret_cast<const char*>(&ttl), sizeof(ttl)) != 0)
            throw std::runtime_error("Could not set multicast TTL");

        SocketHandle ipv6_socket{::socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)};
        const auto identity = savlink::identity::load_or_create_identity();
        const std::string announcement = "SAVLINK/1|" + identity.device_id + "|" +
            local_host_name() + "|" + std::to_string(tcp_port);
        std::unordered_map<std::string, DiscoveryInterface> active;
        auto next_refresh = (std::chrono::steady_clock::time_point::min)();
        auto next_announcement = (std::chrono::steady_clock::time_point::min)();

        while (!stop.stop_requested())
        {
            const auto now = std::chrono::steady_clock::now();
            if (now >= next_refresh)
            {
                const auto interfaces = active_discovery_interfaces();
                std::unordered_map<std::string, DiscoveryInterface> refreshed;
                for (const auto& interface : interfaces)
                    refreshed.emplace(interface.address_text, interface);
                active.swap(refreshed);
                next_refresh = now + std::chrono::seconds{1};
            }

            if (now >= next_announcement)
            {
                for (const auto& [address, interface] : active)
                {
                    (void)address;
                    if (setsockopt(socket.get(), IPPROTO_IP, IP_MULTICAST_IF,
                        reinterpret_cast<const char*>(&interface.address),
                        sizeof(interface.address)) != 0)
                        continue;
                    (void)sendto(socket.get(), announcement.data(),
                        static_cast<int>(announcement.size()), 0,
                        reinterpret_cast<const sockaddr*>(&group), sizeof(group));
                }
                for (const auto& [address, interface] : active) {
                    (void)address;
                    if (interface.ipv6_link_local.empty() || interface.ipv6_interface_index == 0) continue;
                    sockaddr_in6 destination{};
                    destination.sin6_family = AF_INET6;
                    destination.sin6_port = htons(discovery_port);
                    destination.sin6_scope_id = interface.ipv6_interface_index;
                    if (inet_pton(AF_INET6, "ff02::1", &destination.sin6_addr) != 1) continue;
                    DWORD index = interface.ipv6_interface_index;
                    (void)setsockopt(ipv6_socket.get(), IPPROTO_IPV6, IPV6_MULTICAST_IF,
                        reinterpret_cast<const char*>(&index), sizeof(index));
                    (void)sendto(ipv6_socket.get(), announcement.data(),
                        static_cast<int>(announcement.size()), 0,
                        reinterpret_cast<const sockaddr*>(&destination), sizeof(destination));
                }
                next_announcement = now + announce_interval;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{100});
        }
    }

    DiscoveredPeer wait_for_peer(const std::string& target_device_id)
    {
        if (target_device_id.size() != 32 ||
            !std::all_of(target_device_id.begin(), target_device_id.end(), [](unsigned char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            }))
            throw std::invalid_argument("Target device ID must be 32 lowercase hexadecimal characters");

        SocketRuntime runtime;
        std::vector<DiscoveryInterface> interfaces;
        std::unordered_map<std::string, DiscoveryInterface> joined_interfaces;
        SocketHandle socket{::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)};
        sockaddr_in group{};
        group.sin_family = AF_INET;
        group.sin_port = htons(discovery_port);
        if (inet_pton(AF_INET, multicast_address, &group.sin_addr) != 1)
            throw std::runtime_error("Invalid SavLink multicast address");
        configure_socket(socket.get());
        SocketHandle ipv6_socket{::socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)};
        sockaddr_in6 ipv6_bind{};
        ipv6_bind.sin6_family = AF_INET6;
        ipv6_bind.sin6_port = htons(discovery_port);
        ipv6_bind.sin6_addr = in6addr_any;
        (void)bind(ipv6_socket.get(), reinterpret_cast<const sockaddr*>(&ipv6_bind), sizeof(ipv6_bind));
        const auto ipv6_interfaces = active_discovery_interfaces();
        for (const auto& item : ipv6_interfaces) {
            if (item.ipv6_interface_index == 0) continue;
            ipv6_mreq membership{};
            inet_pton(AF_INET6, "ff02::1", &membership.ipv6mr_multiaddr);
            membership.ipv6mr_interface = item.ipv6_interface_index;
            (void)setsockopt(ipv6_socket.get(), IPPROTO_IPV6, IPV6_JOIN_GROUP,
                reinterpret_cast<const char*>(&membership), sizeof(membership));
        }

        const auto identity = savlink::identity::load_or_create_identity();
        std::cout << "Waiting for trusted SavLink device " << target_device_id
                  << " on local networks. Press Ctrl+C to cancel.\n";
        auto next_interface_refresh = (std::chrono::steady_clock::time_point::min)();
        for (;;)
        {
            const auto now = std::chrono::steady_clock::now();
            if (now >= next_interface_refresh)
            {
                interfaces = refresh_interface_memberships(socket.get(), group, joined_interfaces);
                next_interface_refresh = now + std::chrono::seconds{1};
            }

            fd_set read_set;
            FD_ZERO(&read_set);
            FD_SET(socket.get(), &read_set);
            FD_SET(ipv6_socket.get(), &read_set);
            timeval timeout{};
            timeout.tv_sec = 0;
            timeout.tv_usec = 250000;
#ifdef _WIN32
            const int ready = select(0, &read_set, nullptr, nullptr, &timeout);
#else
            const int ready = select(std::max(socket.get(), ipv6_socket.get()) + 1, &read_set, nullptr, nullptr, &timeout);
#endif
            if (ready <= 0) continue;

            std::array<char, max_packet_size> buffer{};
            sockaddr_storage sender{};
#ifdef _WIN32
            int sender_length = sizeof(sender);
#else
            socklen_t sender_length = sizeof(sender);
#endif
            const Socket receive_socket = FD_ISSET(ipv6_socket.get(), &read_set)
                ? ipv6_socket.get() : socket.get();
            const int received = recvfrom(receive_socket, buffer.data(), static_cast<int>(buffer.size()), 0,
                reinterpret_cast<sockaddr*>(&sender), &sender_length);
            if (received <= 0) continue;
            std::string peer_id, peer_name, peer_port;
            if (!is_valid_announcement(std::string_view{buffer.data(), static_cast<std::size_t>(received)},
                                       identity.device_id, peer_id, peer_name, peer_port) ||
                peer_id != target_device_id) continue;

            const auto tcp_port = static_cast<std::uint16_t>(std::stoul(peer_port));
            if (sender.ss_family == AF_INET6) {
                // Pairing currently uses the IPv4 listener. Keep IPv6 discovery enabled
                // for future transport use, but wait for the matching IPv4 beacon here.
                continue;
                const auto* sender6 = reinterpret_cast<const sockaddr_in6*>(&sender);
                std::array<char, INET6_ADDRSTRLEN> address6{};
                if (inet_ntop(AF_INET6, &sender6->sin6_addr, address6.data(),
                              static_cast<socklen_t>(address6.size())) == nullptr) continue;
                std::cout << "Trusted device discovered: " << peer_name
                          << " (device ID: " << peer_id << ") at ["
                          << address6.data() << "]:" << tcp_port << " scope "
                          << sender6->sin6_scope_id << "\n";
                return {peer_id, peer_name, {}, address6.data(),
                        sender6->sin6_scope_id, tcp_port};
            }
            const auto* sender4 = reinterpret_cast<const sockaddr_in*>(&sender);
            std::array<char, INET_ADDRSTRLEN> address4{};
            if (inet_ntop(AF_INET, &sender4->sin_addr, address4.data(),
                          static_cast<socklen_t>(address4.size())) == nullptr) continue;
            std::cout << "Trusted device discovered: " << peer_name
                      << " (device ID: " << peer_id << ") at "
                      << address4.data() << ':' << tcp_port << "\n";
            return {peer_id, peer_name, address4.data(), {}, 0, tcp_port};
        }
    }
}
