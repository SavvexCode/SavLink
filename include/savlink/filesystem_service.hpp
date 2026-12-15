#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>
#include <unordered_map>
#include <mutex>

namespace savlink::filesystem
{
    struct DirectoryEntry
    {
        std::string name;
        bool is_directory{};
        std::uint64_t size{};
    };

    struct FileMetadata
    {
        bool is_directory{};
        std::uint64_t size{};
        std::int64_t modified_unix_ns{};
        std::uint32_t attributes{};
    };

    class ReadOnlyShare
    {
    public:
        explicit ReadOnlyShare(std::filesystem::path root);
        ~ReadOnlyShare();

        ReadOnlyShare(const ReadOnlyShare&) = delete;
        ReadOnlyShare& operator=(const ReadOnlyShare&) = delete;

        [[nodiscard]] std::vector<DirectoryEntry> list(
            const std::string& relative_directory) const;

        [[nodiscard]] std::vector<std::uint8_t> read(
            const std::string& relative_file,
            std::uint64_t offset,
            std::uint32_t length) const;

        // Handles are opaque, scoped to this share/session instance, and capped.
        [[nodiscard]] std::uint64_t open_read(const std::string& relative_file);
        [[nodiscard]] std::uint64_t open_write(const std::string& relative_file, std::uint8_t disposition = 0);
        [[nodiscard]] std::uint64_t open_read_write(const std::string& relative_file, std::uint8_t disposition = 0);
        [[nodiscard]] std::uint32_t write_handle(std::uint64_t handle, std::uint64_t offset, const std::vector<std::uint8_t>& bytes);
        void flush_handle(std::uint64_t handle);
        void lock_handle(std::uint64_t handle, std::uint64_t offset, std::uint64_t length, bool exclusive);
        void unlock_handle(std::uint64_t handle, std::uint64_t offset, std::uint64_t length);
        void create_directory(const std::string& relative_directory);
        void rename_path(const std::string& source, const std::string& destination, bool replace_existing);
        void remove_path(const std::string& relative_path, bool recursive = false);
        [[nodiscard]] FileMetadata stat_path(const std::string& relative_path) const;
        [[nodiscard]] std::vector<std::uint8_t> read_handle(
            std::uint64_t handle, std::uint64_t offset, std::uint32_t length) const;
        void close_handle(std::uint64_t handle);

        [[nodiscard]] const std::filesystem::path& root() const noexcept;

    private:
        [[nodiscard]] std::filesystem::path resolve_existing(
            const std::string& relative_path) const;
        [[nodiscard]] bool is_within_root(
            const std::filesystem::path& candidate) const;

        std::filesystem::path root_;
        void* root_handle_{};
        int root_fd_{-1};
        mutable std::mutex handles_mutex_;
        struct OpenHandle { std::intptr_t native{}; bool readable{}; bool writable{}; };
        std::unordered_map<std::uint64_t, OpenHandle> handles_;
        std::uint64_t next_handle_{1};
    };
}
