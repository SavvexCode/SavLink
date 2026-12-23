#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>
#include "savlink/filesystem_protocol.hpp"

namespace savlink::fsproto
{
    struct Metadata;
    struct DirectoryEntry;
    struct OpenRequest;
}

namespace savlink::secure
{
    // Long-lived authenticated client connection for filesystem providers.
    // All operations are serialized over one TLS 1.3 session.
    class RemoteFilesystemClient
    {
    public:
        RemoteFilesystemClient(const char* host, std::uint16_t port);
        ~RemoteFilesystemClient();
        RemoteFilesystemClient(const RemoteFilesystemClient&) = delete;
        RemoteFilesystemClient& operator=(const RemoteFilesystemClient&) = delete;
        RemoteFilesystemClient(RemoteFilesystemClient&&) noexcept;
        RemoteFilesystemClient& operator=(RemoteFilesystemClient&&) noexcept;

        [[nodiscard]] std::vector<fsproto::DirectoryEntry> list(const std::string& path);
        [[nodiscard]] fsproto::Metadata stat(const std::string& path);
        [[nodiscard]] std::uint64_t open(const fsproto::OpenRequest& request);
        [[nodiscard]] std::vector<std::uint8_t> read(std::uint64_t handle, std::uint64_t offset, std::uint32_t length);
        [[nodiscard]] std::uint32_t write(std::uint64_t handle, std::uint64_t offset, const std::vector<std::uint8_t>& bytes);
        void flush(std::uint64_t handle);
        void close(std::uint64_t handle);
        void make_directory(const std::string& path);
        void rename(const std::string& source, const std::string& destination, bool replace_existing = false);
        void remove(const std::string& path, bool recursive = false);
        void lock(std::uint64_t handle, std::uint64_t offset, std::uint64_t length, bool exclusive);
        void unlock(std::uint64_t handle, std::uint64_t offset, std::uint64_t length);
        [[nodiscard]] bool handle_is_current(std::uint64_t handle) const noexcept;
        [[nodiscard]] std::uint64_t session_generation() const noexcept;

    private:
        struct Impl;
        std::unique_ptr<Impl> impl_;
    };

    // TLS 1.3 transport proof. Both commands bind the session to persistent
    // SavLink device identities and require an existing public-key pin.
    void run_secure_listener(std::uint16_t port);
    void run_secure_client(const char* host, std::uint16_t port);
    void run_share_listener(std::uint16_t port, const std::filesystem::path& root, bool allow_lan = false, bool allow_write = false);
    void run_share_client(const char* host, std::uint16_t port, const std::string& filename);
    void run_share_put_client(const char* host, std::uint16_t port, const std::filesystem::path& local_file, const std::string& remote_path);
    void run_share_mkdir_client(const char* host, std::uint16_t port, const std::string& remote_path);
    void run_share_get_client(const char* host, std::uint16_t port, const std::string& remote_path, const std::filesystem::path& local_file);
    void run_share_rename_client(const char* host, std::uint16_t port, const std::string& source, const std::string& destination, bool replace_existing = false);
    void run_share_remove_client(const char* host, std::uint16_t port, const std::string& remote_path);
    void run_share_stat_client(const char* host, std::uint16_t port, const std::string& remote_path);
}
