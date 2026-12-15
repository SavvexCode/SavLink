#include "savlink/tcp_transport.hpp"

#include <array>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace
{
#ifdef _WIN32
    using Socket = SOCKET;
    constexpr Socket invalid_socket = INVALID_SOCKET;
    void close_socket(Socket value) { closesocket(value); }
#else
    using Socket = int;
    constexpr Socket invalid_socket = -1;
    void close_socket(Socket value) { close(value); }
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
                throw std::runtime_error("WSAStartup failed: " + std::to_string(result));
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
        SocketHandle() = default;
        explicit SocketHandle(Socket value) : value_(value)
        {
            if (value_ == invalid_socket)
                throw std::runtime_error("Could not create TCP socket");
        }
        ~SocketHandle()
        {
            if (value_ != invalid_socket)
                close_socket(value_);
        }
        SocketHandle(const SocketHandle&) = delete;
        SocketHandle& operator=(const SocketHandle&) = delete;
        SocketHandle(SocketHandle&& other) noexcept : value_(other.value_)
        {
            other.value_ = invalid_socket;
        }
        SocketHandle& operator=(SocketHandle&& other) noexcept
        {
            if (this != &other)
            {
                if (value_ != invalid_socket)
                    close_socket(value_);
                value_ = other.value_;
                other.value_ = invalid_socket;
            }
            return *this;
        }
        [[nodiscard]] Socket get() const { return value_; }
    private:
        Socket value_;
    };

    void send_all(Socket socket, std::string_view data)
    {
        std::size_t sent_total = 0;
        while (sent_total < data.size())
        {
#ifdef _WIN32
            const int sent = send(socket, data.data() + sent_total,
                                  static_cast<int>(data.size() - sent_total), 0);
#else
            const auto sent = send(socket, data.data() + sent_total,
                                   data.size() - sent_total, MSG_NOSIGNAL);
#endif
            if (sent <= 0)
                throw std::runtime_error("TCP send failed or connection closed");
            sent_total += static_cast<std::size_t>(sent);
        }
    }

    std::string receive_line(Socket socket)
    {
        std::string result;
        result.reserve(64);
        while (result.size() < 128)
        {
            char character{};
            const int received = recv(socket, &character, 1, 0);
            if (received <= 0)
                throw std::runtime_error("TCP connection closed before a complete message arrived");
            if (character == '\n')
                return result;
            if (character != '\r')
                result.push_back(character);
        }
        throw std::runtime_error("TCP protocol message exceeded 128 bytes");
    }

    sockaddr_in loopback_address(std::uint16_t port)
    {
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        return address;
    }
}

namespace savlink::transport
{
    void run_tcp_listener(std::uint16_t port)
    {
        SocketRuntime runtime;
        SocketHandle listener{::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)};

        const int reuse = 1;
        if (setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR,
                       reinterpret_cast<const char*>(&reuse), sizeof(reuse)) != 0)
            throw std::runtime_error("Could not configure TCP listener socket");

        const auto address = loopback_address(port);
        if (bind(listener.get(), reinterpret_cast<const sockaddr*>(&address),
                 sizeof(address)) != 0)
            throw std::runtime_error("Could not bind TCP listener to 127.0.0.1");

        if (listen(listener.get(), 1) != 0)
            throw std::runtime_error("Could not start TCP listener");

        std::cout << "SavLink TCP test listener waiting on 127.0.0.1:" << port << "\n";
        std::cout << "Loopback only: this listener is not reachable from other computers.\n";

        sockaddr_in peer{};
#ifdef _WIN32
        int peer_length = sizeof(peer);
#else
        socklen_t peer_length = sizeof(peer);
#endif
        SocketHandle connection{accept(listener.get(),
            reinterpret_cast<sockaddr*>(&peer), &peer_length)};

        const auto request = receive_line(connection.get());
        if (request != "SAVLINK/1 CONNECT")
            throw std::runtime_error("Rejected unexpected TCP protocol greeting");

        send_all(connection.get(), "SAVLINK/1 ACCEPTED\n");
        std::cout << "TCP handshake completed with a local client.\n";
        std::cout << "No authentication or file operations took place.\n";
    }

    void run_tcp_client(std::string_view host, std::uint16_t port)
    {
        SocketRuntime runtime;
        addrinfo hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;

        addrinfo* results = nullptr;
        const std::string host_string{host};
        const std::string service = std::to_string(port);
        const int lookup = getaddrinfo(host_string.c_str(), service.c_str(), &hints, &results);
        if (lookup != 0)
            throw std::runtime_error("Could not resolve TCP server address");

        SocketHandle connection{};
        std::string last_error = "No usable TCP address was found";
        for (auto* current = results; current != nullptr; current = current->ai_next)
        {
            const Socket candidate = ::socket(current->ai_family, current->ai_socktype,
                                              current->ai_protocol);
            if (candidate == invalid_socket)
                continue;

            if (::connect(candidate, current->ai_addr,
                          static_cast<int>(current->ai_addrlen)) == 0)
            {
                connection = SocketHandle{candidate};
                last_error.clear();
                break;
            }

            close_socket(candidate);
            last_error = "Could not connect to the TCP listener";
        }
        freeaddrinfo(results);

        if (!last_error.empty())
            throw std::runtime_error(last_error);

        send_all(connection.get(), "SAVLINK/1 CONNECT\n");
        const auto response = receive_line(connection.get());
        if (response != "SAVLINK/1 ACCEPTED")
            throw std::runtime_error("TCP server returned an unexpected response");

        std::cout << "TCP connection established with " << host << ':' << port << "\n";
        std::cout << "Protocol greeting accepted.\n";
        std::cout << "This is an unauthenticated transport test, not a trusted session.\n";
    }
}
