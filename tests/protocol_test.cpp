#include "savlink/protocol.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{
    void require(bool condition, const char* message)
    {
        if (!condition) throw std::runtime_error(message);
    }

    template <typename Function>
    void require_throws(Function&& function, const char* message)
    {
        try { function(); }
        catch (const std::exception&) { return; }
        throw std::runtime_error(message);
    }
}

int main()
{
    using namespace savlink::protocol;
    try
    {
        Frame original;
        original.opcode = Opcode::write;
        original.request_id = 0x0102030405060708ULL;
        original.payload = {0x00, 0x01, 0x7f, 0x80, 0xff};

        const auto wire = encode_frame(original);
        require(wire.size() == header_size + original.payload.size(), "encoded frame size");
        require(wire[0] == 'S' && wire[1] == 'V' && wire[2] == 'L' && wire[3] == 'K',
                "wire magic");
        require(wire[4] == 0 && wire[5] == wire_version, "version is big-endian");
        require(wire[12] == 1 && wire[19] == 8, "request ID is big-endian");

        const auto decoded = decode_frame(wire);
        require(decoded.opcode == original.opcode && decoded.request_id == original.request_id &&
                decoded.flags == original.flags && decoded.payload == original.payload,
                "frame round trip");

        Frame maximum_read_response;
        maximum_read_response.opcode = Opcode::response;
        maximum_read_response.flags = response_flag;
        maximum_read_response.request_id = 2;
        maximum_read_response.payload.resize(max_payload_size, 0xA5);
        const auto maximum_wire = encode_frame(maximum_read_response);
        const auto maximum_decoded = decode_frame(maximum_wire);
        require(maximum_decoded.payload.size() == max_payload_size &&
                maximum_decoded.payload.front() == 0xA5 && maximum_decoded.payload.back() == 0xA5,
                "maximum 4 MiB READ response frame should round trip");

        require_throws([&] { (void)decode_frame(std::span<const std::uint8_t>(wire).first(10)); },
                       "truncated header must fail");
        auto trailing = wire;
        trailing.push_back(0);
        require_throws([&] { (void)decode_frame(trailing); }, "trailing bytes must fail");
        auto bad_magic = wire;
        bad_magic[0] = 'X';
        require_throws([&] { (void)decode_frame(bad_magic); }, "bad magic must fail");
        auto bad_version = wire;
        bad_version[5] = 2;
        require_throws([&] { (void)decode_frame(bad_version); }, "unsupported version must fail");
        auto bad_reserved = wire;
        bad_reserved[11] = 1;
        require_throws([&] { (void)decode_frame(bad_reserved); }, "reserved bits must be zero");
        auto bad_flags = wire;
        bad_flags[9] = 0x80;
        require_throws([&] { (void)decode_frame(bad_flags); }, "unknown flags must fail");
        auto bad_id = wire;
        for (std::size_t i = 12; i < 20; ++i) bad_id[i] = 0;
        require_throws([&] { (void)decode_frame(bad_id); }, "zero request ID must fail");
        auto bad_length = wire;
        bad_length[23] = 0xff;
        require_throws([&] { (void)decode_frame(bad_length); }, "mismatched payload length must fail");

        Frame invalid = original;
        invalid.request_id = 0;
        require_throws([&] { (void)encode_frame(invalid); }, "encoder must reject zero request ID");
        invalid = original;
        invalid.flags = 0x8000;
        require_throws([&] { (void)encode_frame(invalid); }, "encoder must reject unknown flags");
        invalid = original;
        invalid.opcode = static_cast<Opcode>(999);
        require_throws([&] { (void)encode_frame(invalid); }, "encoder must reject unknown opcode");

        std::cout << "SavLink frame protocol tests passed.\n";
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << "SavLink frame protocol test failed: " << error.what() << '\n';
        return 1;
    }
}
