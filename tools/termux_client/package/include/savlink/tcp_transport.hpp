#pragma once

#include <cstdint>
#include <string_view>

namespace savlink::transport
{
    // Development proof-of-connection. The listener binds to loopback only.
    // This exchange does not authenticate a device or authorize file access.
    void run_tcp_listener(std::uint16_t port);
    void run_tcp_client(std::string_view host, std::uint16_t port);
}
