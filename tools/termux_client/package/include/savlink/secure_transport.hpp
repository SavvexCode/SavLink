#pragma once

#include <cstdint>
#include <filesystem>
#include <string>

namespace savlink::secure
{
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
