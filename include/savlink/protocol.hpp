#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace savlink::protocol
{
    inline constexpr std::uint16_t wire_version = 1;
    inline constexpr std::size_t header_size = 24;
    inline constexpr std::uint32_t max_payload_size = 4U * 1024U * 1024U;

    enum class Opcode : std::uint16_t
    {
        hello = 1,
        list = 10,
        stat = 11,
        open = 12,
        read = 13,
        write = 14,
        create = 15,
        make_directory = 16,
        rename = 17,
        remove = 18,
        flush = 19,
        close = 20,
        lock = 21,
        unlock = 22,
        response = 100,
        error = 101
    };

    enum FrameFlag : std::uint16_t
    {
        response_flag = 0x0001,
        event_flag = 0x0002
    };

    struct Frame
    {
        Opcode opcode{};
        std::uint16_t flags{};
        std::uint64_t request_id{};
        std::vector<std::uint8_t> payload;
    };

    // Encodes a complete frame. All integers are big-endian; no native structs
    // or compiler-dependent layouts are placed on the wire.
    [[nodiscard]] std::vector<std::uint8_t> encode_frame(const Frame& frame);

    // Decodes exactly one complete frame. Partial, oversized, malformed, or
    // trailing bytes are rejected; socket code must read the declared length.
    [[nodiscard]] Frame decode_frame(std::span<const std::uint8_t> bytes);
}
