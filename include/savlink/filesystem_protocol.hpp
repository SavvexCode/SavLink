#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace savlink::fsproto
{
    // A single READ response must fit within protocol::max_payload_size (4 MiB).
    inline constexpr std::uint32_t max_read_chunk = 4U * 1024U * 1024U;
    // WRITE retains its existing 1 MiB cap because its request includes framing fields.
    inline constexpr std::uint32_t max_write_chunk = 1U * 1024U * 1024U;
    inline constexpr std::uint16_t max_path_bytes = 4096;

    enum class AccessMode : std::uint8_t { read = 1, write = 2, read_write = 3 };
    enum class CreateMode : std::uint8_t
    {
        open_existing = 0, create_new = 1, create_always = 2,
        open_or_create = 3, truncate_existing = 4
    };
    enum class EntryType : std::uint8_t { file = 0, directory = 1 };

    enum class ErrorCode : std::uint16_t
    {
        invalid_request = 1, not_found = 2, access_denied = 3,
        already_exists = 4, not_directory = 5, is_directory = 6,
        invalid_handle = 7, range_error = 8, sharing_violation = 9,
        io_error = 10, unsupported = 11, resource_limit = 12
    };

    struct PathRequest { std::string path; };
    struct OpenRequest
    {
        std::string path;
        AccessMode access{AccessMode::read};
        CreateMode create{CreateMode::open_existing};
    };
    struct HandleRequest { std::uint64_t handle{}; };
    struct ReadRequest
    {
        std::uint64_t handle{};
        std::uint64_t offset{};
        std::uint32_t length{};
    };
    struct WriteRequest
    {
        std::uint64_t handle{};
        std::uint64_t offset{};
        std::vector<std::uint8_t> bytes;
    };
    struct RenameRequest
    {
        std::string source;
        std::string destination;
        bool replace_existing{};
    };
    struct RemoveRequest { std::string path; bool recursive{}; };
    struct LockRequest
    {
        std::uint64_t handle{};
        std::uint64_t offset{};
        std::uint64_t length{};
        bool exclusive{};
    };
    struct Metadata
    {
        EntryType type{EntryType::file};
        std::uint64_t size{};
        std::int64_t modified_unix_ns{};
        std::uint32_t attributes{};
    };
    struct DirectoryEntry
    {
        std::string name;
        Metadata metadata;
    };
    struct Error
    {
        ErrorCode code{ErrorCode::io_error};
        std::string message;
    };

    [[nodiscard]] std::vector<std::uint8_t> encode_path(const PathRequest&);
    [[nodiscard]] PathRequest decode_path(const std::vector<std::uint8_t>&);
    [[nodiscard]] std::vector<std::uint8_t> encode_open(const OpenRequest&);
    [[nodiscard]] OpenRequest decode_open(const std::vector<std::uint8_t>&);
    [[nodiscard]] std::vector<std::uint8_t> encode_handle(const HandleRequest&);
    [[nodiscard]] HandleRequest decode_handle(const std::vector<std::uint8_t>&);
    [[nodiscard]] std::vector<std::uint8_t> encode_read(const ReadRequest&);
    [[nodiscard]] ReadRequest decode_read(const std::vector<std::uint8_t>&);
    [[nodiscard]] std::vector<std::uint8_t> encode_write(const WriteRequest&);
    [[nodiscard]] WriteRequest decode_write(const std::vector<std::uint8_t>&);
    [[nodiscard]] std::vector<std::uint8_t> encode_rename(const RenameRequest&);
    [[nodiscard]] RenameRequest decode_rename(const std::vector<std::uint8_t>&);
    [[nodiscard]] std::vector<std::uint8_t> encode_remove(const RemoveRequest&);
    [[nodiscard]] RemoveRequest decode_remove(const std::vector<std::uint8_t>&);
    [[nodiscard]] std::vector<std::uint8_t> encode_lock(const LockRequest&);
    [[nodiscard]] LockRequest decode_lock(const std::vector<std::uint8_t>&);
    [[nodiscard]] std::vector<std::uint8_t> encode_metadata(const Metadata&);
    [[nodiscard]] Metadata decode_metadata(const std::vector<std::uint8_t>&);
    [[nodiscard]] std::vector<std::uint8_t> encode_listing(const std::vector<DirectoryEntry>&);
    [[nodiscard]] std::vector<DirectoryEntry> decode_listing(const std::vector<std::uint8_t>&);
    [[nodiscard]] std::vector<std::uint8_t> encode_error(const Error&);
    [[nodiscard]] Error decode_error(const std::vector<std::uint8_t>&);
}
