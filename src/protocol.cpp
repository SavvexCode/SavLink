#include "savlink/protocol.hpp"

#include <limits>
#include <stdexcept>

namespace
{
    constexpr std::uint8_t magic[4] = {'S', 'V', 'L', 'K'};
    constexpr std::uint16_t allowed_flags = savlink::protocol::response_flag |
                                             savlink::protocol::event_flag;

    bool known_opcode(std::uint16_t value)
    {
        switch (static_cast<savlink::protocol::Opcode>(value))
        {
        case savlink::protocol::Opcode::hello:
        case savlink::protocol::Opcode::list:
        case savlink::protocol::Opcode::stat:
        case savlink::protocol::Opcode::open:
        case savlink::protocol::Opcode::read:
        case savlink::protocol::Opcode::write:
        case savlink::protocol::Opcode::create:
        case savlink::protocol::Opcode::make_directory:
        case savlink::protocol::Opcode::rename:
        case savlink::protocol::Opcode::remove:
        case savlink::protocol::Opcode::flush:
        case savlink::protocol::Opcode::close:
        case savlink::protocol::Opcode::lock:
        case savlink::protocol::Opcode::unlock:
        case savlink::protocol::Opcode::response:
        case savlink::protocol::Opcode::error:
            return true;
        }
        return false;
    }

    void put_u16(std::vector<std::uint8_t>& out, std::uint16_t value)
    {
        out.push_back(static_cast<std::uint8_t>(value >> 8));
        out.push_back(static_cast<std::uint8_t>(value));
    }

    void put_u32(std::vector<std::uint8_t>& out, std::uint32_t value)
    {
        for (int shift = 24; shift >= 0; shift -= 8)
            out.push_back(static_cast<std::uint8_t>(value >> shift));
    }

    void put_u64(std::vector<std::uint8_t>& out, std::uint64_t value)
    {
        for (int shift = 56; shift >= 0; shift -= 8)
            out.push_back(static_cast<std::uint8_t>(value >> shift));
    }

    std::uint16_t get_u16(std::span<const std::uint8_t> bytes, std::size_t offset)
    {
        return static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(bytes[offset]) << 8) | bytes[offset + 1]);
    }

    std::uint32_t get_u32(std::span<const std::uint8_t> bytes, std::size_t offset)
    {
        std::uint32_t value = 0;
        for (std::size_t i = 0; i < 4; ++i)
            value = (value << 8) | bytes[offset + i];
        return value;
    }

    std::uint64_t get_u64(std::span<const std::uint8_t> bytes, std::size_t offset)
    {
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < 8; ++i)
            value = (value << 8) | bytes[offset + i];
        return value;
    }
}

namespace savlink::protocol
{
    std::vector<std::uint8_t> encode_frame(const Frame& frame)
    {
        const auto opcode = static_cast<std::uint16_t>(frame.opcode);
        if (!known_opcode(opcode))
            throw std::invalid_argument("Unknown SavLink protocol opcode");
        if ((frame.flags & ~allowed_flags) != 0)
            throw std::invalid_argument("SavLink frame contains unsupported flags");
        if (frame.request_id == 0)
            throw std::invalid_argument("SavLink request ID zero is reserved");
        if (frame.payload.size() > max_payload_size)
            throw std::length_error("SavLink frame payload exceeds the 4 MiB limit");

        std::vector<std::uint8_t> out;
        out.reserve(header_size + frame.payload.size());
        out.insert(out.end(), std::begin(magic), std::end(magic));
        put_u16(out, wire_version);
        put_u16(out, opcode);
        put_u16(out, frame.flags);
        put_u16(out, 0); // Reserved; must remain zero for version 1.
        put_u64(out, frame.request_id);
        put_u32(out, static_cast<std::uint32_t>(frame.payload.size()));
        out.insert(out.end(), frame.payload.begin(), frame.payload.end());
        return out;
    }

    Frame decode_frame(std::span<const std::uint8_t> bytes)
    {
        if (bytes.size() < header_size)
            throw std::runtime_error("Truncated SavLink frame header");
        for (std::size_t i = 0; i < 4; ++i)
            if (bytes[i] != magic[i])
                throw std::runtime_error("Invalid SavLink frame magic");

        if (get_u16(bytes, 4) != wire_version)
            throw std::runtime_error("Unsupported SavLink wire protocol version");

        const auto opcode_value = get_u16(bytes, 6);
        if (!known_opcode(opcode_value))
            throw std::runtime_error("Unknown SavLink frame opcode");

        const auto flags = get_u16(bytes, 8);
        if ((flags & ~allowed_flags) != 0)
            throw std::runtime_error("SavLink frame contains unsupported flags");
        if (get_u16(bytes, 10) != 0)
            throw std::runtime_error("SavLink frame reserved field must be zero");

        const auto request_id = get_u64(bytes, 12);
        if (request_id == 0)
            throw std::runtime_error("SavLink request ID zero is reserved");

        const auto payload_size = get_u32(bytes, 20);
        if (payload_size > max_payload_size)
            throw std::length_error("SavLink frame payload exceeds the 4 MiB limit");
        if (bytes.size() != header_size + payload_size)
            throw std::runtime_error("SavLink frame length does not match its header");

        Frame frame;
        frame.opcode = static_cast<Opcode>(opcode_value);
        frame.flags = flags;
        frame.request_id = request_id;
        frame.payload.assign(bytes.begin() + static_cast<std::ptrdiff_t>(header_size),
                             bytes.end());
        return frame;
    }
}
