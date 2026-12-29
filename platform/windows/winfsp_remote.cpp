#include "savlink/winfsp_remote.hpp"

#include "savlink/secure_transport.hpp"
#include "savlink/block_cache.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#ifdef _MSC_VER
typedef LONG *PNTSTATUS;
#endif
#include <cstddef>
#ifndef _MSC_VER
#ifdef _ReadWriteBarrier
#undef _ReadWriteBarrier
#endif
inline void _ReadWriteBarrier(void) { __asm__ __volatile__("" ::: "memory"); }
#endif
#include <winfsp/winfsp.h>
#include <sddl.h>

static_assert(sizeof(FSP_FSCTL_VOLUME_PARAMS) == 504,
              "WinFsp volume parameter ABI does not match the x64 SDK layout");
static_assert(sizeof(FSP_FILE_SYSTEM) == 792,
              "WinFsp file system ABI does not match the x64 SDK layout");
static_assert(sizeof(FSP_FILE_SYSTEM_INTERFACE) == 512,
              "WinFsp callback interface ABI does not match the x64 SDK layout");
static_assert(offsetof(FSP_FILE_SYSTEM, Interface) == 728,
              "WinFsp callback interface offset does not match the x64 SDK layout");

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <iterator>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <unordered_map>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

namespace
{
    HANDLE debug_log_handle = INVALID_HANDLE_VALUE;

    void trace_callback(const char* name) noexcept
    {
        static std::mutex trace_mutex;
        if (!GetEnvironmentVariableW(L"SAVLINK_DEBUG", nullptr, 0)) return;
        try
        {
            std::lock_guard<std::mutex> lock(trace_mutex);
            std::ofstream log("winfsp-callback.log", std::ios::app);
            if (log) log << name << '\n';
        }
        catch (...) {}
    }

    struct MountState
    {
        explicit MountState(const char* host, std::uint16_t port, bool writable_mount)
            : metadata_client(host, port), io_client(host, port), writable(writable_mount) {
            for (auto& client : read_clients)
                client = std::make_unique<savlink::secure::RemoteFilesystemClient>(host, port);
            char mode[16]{};
            const auto length = GetEnvironmentVariableA("SAVLINK_GAMING_MODE", mode, sizeof(mode));
            if (length > 0 && std::string(mode, length) == "1")
                block_cache.set_mode(savlink::cache::BoundedBlockCache::Mode::gaming);
        }

        savlink::secure::RemoteFilesystemClient metadata_client;
        savlink::secure::RemoteFilesystemClient io_client;
        std::array<std::unique_ptr<savlink::secure::RemoteFilesystemClient>, 4> read_clients;
        bool writable{};
        std::mutex cache_mutex;
        std::atomic<std::uint64_t> generation{1};
        std::unordered_map<std::string, std::pair<std::chrono::steady_clock::time_point, std::optional<savlink::fsproto::Metadata>>> metadata_cache;
        std::unordered_map<std::string, std::pair<std::chrono::steady_clock::time_point, std::vector<savlink::fsproto::DirectoryEntry>>> listing_cache;
        savlink::cache::BoundedBlockCache block_cache;

        static std::string key(const std::string& path)
        {
            std::string result=path;
            std::transform(result.begin(),result.end(),result.begin(),
                [](unsigned char c){ return static_cast<char>(std::tolower(c)); });
            return result;
        }

        // For use after a change, or when a stale size could damage data.
        savlink::fsproto::Metadata stat_fresh(const std::string& path)
        {
            invalidate(path);
            return stat_cached(path);
        }

        savlink::fsproto::Metadata stat_cached(const std::string& path)
        {
            const auto k=key(path);
            const auto now=std::chrono::steady_clock::now();
            {
                std::lock_guard lock(cache_mutex);
                auto it=metadata_cache.find(k);
                if(it!=metadata_cache.end() && now-it->second.first<std::chrono::seconds(3)) {
                    if(it->second.second) return *it->second.second;
                    throw std::runtime_error("Remote path not found");
                }
            }
            const auto seen=generation.load();
            try {
                auto value=metadata_client.stat(path);
                std::lock_guard lock(cache_mutex);
                if(seen!=generation.load()) return value;
                metadata_cache[k]={now,value};
                if(metadata_cache.size()>512) metadata_cache.erase(metadata_cache.begin());
                return value;
            } catch(const std::exception& error) {
                // Remember only a real "not found", never a network failure.
                std::string message=key(error.what());
                if(message.find("not found")!=std::string::npos || message.find("does not exist")!=std::string::npos ||
                   message.find("no such")!=std::string::npos) {
                    std::lock_guard lock(cache_mutex);
                    if(seen==generation.load()) metadata_cache[k]={now,std::nullopt};
                }
                throw;
            }
        }

        std::vector<savlink::fsproto::DirectoryEntry> list_cached(const std::string& path)
        {
            const auto k=key(path);
            const auto now=std::chrono::steady_clock::now();
            {
                std::lock_guard lock(cache_mutex);
                auto it=listing_cache.find(k);
                if(it!=listing_cache.end() && now-it->second.first<std::chrono::seconds(3))
                    return it->second.second;
            }
            const auto seen=generation.load();
            auto value=metadata_client.list(path);
            std::lock_guard lock(cache_mutex);
            if(seen!=generation.load()) return value;
            listing_cache[k]={now,value};
            if(listing_cache.size()>512) listing_cache.erase(listing_cache.begin());
            return value;
        }

        void invalidate(const std::string& path={})
        {
            std::lock_guard lock(cache_mutex);
            ++generation;
            if(path.empty()) { metadata_cache.clear(); listing_cache.clear(); return; }
            const auto k=key(path);
            metadata_cache.erase(k);
            listing_cache.erase(k);
            const auto slash=k.find_last_of('/');
            listing_cache.erase(slash==std::string::npos?std::string{}:k.substr(0,slash));
        }
    };

    struct OpenContext
    {
        std::uint64_t next_read_offset{};
        std::uint64_t read_ahead_generation{};
        std::string path;
        std::uint64_t remote_handle{};
        std::array<std::uint64_t, 4> read_handles{};
        std::array<std::uint64_t, 4> read_generations{};
        std::uint64_t size{};
        std::uint64_t session_generation{};
        PVOID dir_buffer{};
        bool directory{};
        bool writable{};
        std::mutex read_mutex;
        std::uint64_t read_ahead_offset{};
        std::vector<std::uint8_t> read_ahead;
    };

    std::string utf8(PWSTR value)
    {
        if (!value) return {};
        const int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
            value, -1, nullptr, 0, nullptr, nullptr);
        if (needed <= 0) throw std::runtime_error("Invalid UTF-16 path from Windows");
        std::string result(static_cast<std::size_t>(needed), '\0');
        if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
            value, -1, result.data(), needed, nullptr, nullptr) <= 0)
            throw std::runtime_error("Could not convert Windows path to UTF-8");
        result.resize(static_cast<std::size_t>(needed - 1));
        for (auto& ch : result) if (ch == '\\') ch = '/';
        while (!result.empty() && result.front() == '/') result.erase(result.begin());
        return result;
    }

    std::wstring wide(const std::string& value)
    {
        if (value.empty()) return {};
        const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            value.data(), static_cast<int>(value.size()), nullptr, 0);
        if (needed <= 0) throw std::runtime_error("Remote filename is not valid UTF-8");
        std::wstring result(static_cast<std::size_t>(needed), L'\0');
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            value.data(), static_cast<int>(value.size()), result.data(), needed) <= 0)
            throw std::runtime_error("Could not convert remote filename to UTF-16");
        return result;
    }

    std::string join_path(const std::string& parent, const std::wstring& child)
    {
        const auto name = utf8(const_cast<PWSTR>(child.c_str()));
        return parent.empty() ? name : parent + "/" + name;
    }

    UINT64 filetime_from_unix_ns(std::int64_t ns)
    {
        constexpr UINT64 epoch = 116444736000000000ULL;
        if (ns <= 0) return epoch;
        const auto ticks = static_cast<UINT64>(ns / 100);
        return ticks > UINT64_MAX - epoch ? UINT64_MAX : epoch + ticks;
    }

    void fill_file_info(const savlink::fsproto::Metadata& metadata,
                        FSP_FSCTL_FILE_INFO* info)
    {
        std::memset(info, 0, sizeof(*info));
        const bool directory = metadata.type == savlink::fsproto::EntryType::directory;
        info->FileAttributes = metadata.attributes;
        if (directory) info->FileAttributes |= FILE_ATTRIBUTE_DIRECTORY;
        else if (info->FileAttributes == 0) info->FileAttributes = FILE_ATTRIBUTE_NORMAL;
        info->FileSize = directory ? 0 : metadata.size;
        info->AllocationSize = directory ? 0 : ((metadata.size + 4095ULL) & ~4095ULL);
        const auto timestamp = filetime_from_unix_ns(metadata.modified_unix_ns);
        info->CreationTime = timestamp;
        info->LastAccessTime = timestamp;
        info->LastWriteTime = timestamp;
        info->ChangeTime = timestamp;
        info->HardLinks = 1;
    }

    bool contains_ci(const std::string& haystack, const char* needle)
    {
        const auto needle_len = std::strlen(needle);
        if (needle_len == 0) return true;
        auto it = std::search(
            haystack.begin(), haystack.end(),
            needle, needle + needle_len,
            [](char a, char b) {
                return std::tolower(static_cast<unsigned char>(a)) ==
                       std::tolower(static_cast<unsigned char>(b));
            });
        return it != haystack.end();
    }

    bool is_stale_handle_error(const std::string& message)
    {
        return contains_ci(message, "unknown or closed") ||
               contains_ci(message, "invalid file handle") ||
               contains_ci(message, "disconnected") ||
               contains_ci(message, "socket send failed") ||
               contains_ci(message, "timed out") ||
               contains_ci(message, "decryptmessage") ||
               contains_ci(message, "encryptmessage");
    }

    NTSTATUS map_exception(const std::exception& error)
    {
        const std::string message = error.what();
        if (contains_ci(message, "not found") ||
            contains_ci(message, "no such") ||
            contains_ci(message, "does not exist") ||
            contains_ci(message, "document metadata unavailable"))
            return STATUS_OBJECT_NAME_NOT_FOUND;
        if (contains_ci(message, "already exists"))
            return STATUS_OBJECT_NAME_COLLISION;
        if (contains_ci(message, "read-only"))
            return STATUS_MEDIA_WRITE_PROTECTED;
        if (contains_ci(message, "not empty"))
            return STATUS_DIRECTORY_NOT_EMPTY;
        if (contains_ci(message, "not a directory"))
            return STATUS_NOT_A_DIRECTORY;
        if (contains_ci(message, "is a directory") ||
            contains_ci(message, "directory as a file") ||
            contains_ci(message, "open a directory"))
            return STATUS_FILE_IS_A_DIRECTORY;
        if (contains_ci(message, "outside the opened file") ||
            contains_ci(message, "beyond end of file"))
            return STATUS_END_OF_FILE;
        if (contains_ci(message, "access denied") ||
            contains_ci(message, "permission") ||
            contains_ci(message, "refused") ||
            contains_ci(message, "does not permit"))
            return STATUS_ACCESS_DENIED;
        return STATUS_IO_DEVICE_ERROR;
    }

    MountState* state(FSP_FILE_SYSTEM* fs)
    {
        return static_cast<MountState*>(fs->UserContext);
    }

    NTSTATUS get_volume_info(FSP_FILE_SYSTEM*, FSP_FSCTL_VOLUME_INFO* info)
    {
        trace_callback("GetVolumeInfo");
        std::memset(info, 0, sizeof(*info));
        const wchar_t label[] = L"SavLink";
        info->VolumeLabelLength = static_cast<UINT16>((std::size(label) - 1) * sizeof(wchar_t));
        std::memcpy(info->VolumeLabel, label, info->VolumeLabelLength);
        return STATUS_SUCCESS;
    }

    NTSTATUS set_volume_label(FSP_FILE_SYSTEM*, PWSTR label, FSP_FSCTL_VOLUME_INFO* info)
    {
        std::memset(info, 0, sizeof(*info));
        const auto length = std::min<std::size_t>(wcslen(label), std::size(info->VolumeLabel));
        info->VolumeLabelLength = static_cast<UINT16>(length * sizeof(wchar_t));
        std::memcpy(info->VolumeLabel, label, info->VolumeLabelLength);
        return STATUS_SUCCESS;
    }

    NTSTATUS get_security_by_name(FSP_FILE_SYSTEM* fs, PWSTR file_name,
        PUINT32 attributes, PSECURITY_DESCRIPTOR security, SIZE_T* security_size)
    {
        trace_callback("GetSecurityByName");
        (void)security;
        try
        {
            const auto metadata = state(fs)->stat_cached(utf8(file_name));
            if (attributes)
            {
                *attributes = metadata.attributes;
                if (metadata.type == savlink::fsproto::EntryType::directory)
                    *attributes |= FILE_ATTRIBUTE_DIRECTORY;
                else if (*attributes == 0)
                    *attributes = FILE_ATTRIBUTE_NORMAL;
            }
            // PersistentAcls is disabled for this read-only remote volume.
            // Report no per-file security descriptor; WinFsp will not perform
            // a user-mode ACL check against a synthetic descriptor.
            if (security_size) *security_size = 0;
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error)
        {
            trace_callback((std::string("GetSecurityByNameError: ") + error.what()).c_str());
            return map_exception(error);
        }
    }

    // Reopens (never truncates) a file whose connection was replaced.
    void refresh_handle(MountState* mount, OpenContext* context)
    {
        if (context->directory || mount->io_client.handle_is_current(context->remote_handle)) return;
        context->remote_handle = mount->io_client.open({context->path,
            context->writable ? savlink::fsproto::AccessMode::read_write
                              : savlink::fsproto::AccessMode::read,
            savlink::fsproto::CreateMode::open_existing});
        context->session_generation = mount->io_client.session_generation();
    }

    NTSTATUS open_remote(FSP_FILE_SYSTEM* fs, PWSTR file_name, UINT32 create_options,
        UINT32 granted_access, PVOID* file_context, FSP_FSCTL_FILE_INFO* info)
    {
        trace_callback("Open");
        try
        {
            if (!state(fs)->writable &&
                (granted_access & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA |
                                   FILE_WRITE_ATTRIBUTES | DELETE)))
                return STATUS_MEDIA_WRITE_PROTECTED;

            auto context = std::make_unique<OpenContext>();
            context->path = utf8(file_name);
            const auto metadata = state(fs)->stat_cached(context->path);
            context->directory = metadata.type == savlink::fsproto::EntryType::directory;
            if (context->directory && (create_options & 0x00000040U /* FILE_NON_DIRECTORY_FILE */))
                return STATUS_FILE_IS_A_DIRECTORY;
            if (!context->directory && (create_options & 0x00000001U /* FILE_DIRECTORY_FILE */))
                return STATUS_NOT_A_DIRECTORY;

            context->size = metadata.size;
            context->writable = (granted_access & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0;
            if (!context->directory)
            {
                context->remote_handle = state(fs)->io_client.open({
                    context->path,
                    context->writable
                        ? savlink::fsproto::AccessMode::read_write
                        : savlink::fsproto::AccessMode::read,
                    savlink::fsproto::CreateMode::open_existing});
                context->session_generation = state(fs)->io_client.session_generation();
            }
            fill_file_info(metadata, info);
            *file_context = context.release();
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error)
        {
            trace_callback((std::string("OpenError: ") + error.what()).c_str());
            return map_exception(error);
        }
    }

    NTSTATUS create_remote(FSP_FILE_SYSTEM* fs, PWSTR file_name, UINT32 create_options,
        UINT32 granted_access, UINT32 file_attributes, PSECURITY_DESCRIPTOR,
        UINT64, PVOID* file_context, FSP_FSCTL_FILE_INFO* info)
    {
        trace_callback("Create");
        try
        {
            if (!state(fs)->writable) return STATUS_MEDIA_WRITE_PROTECTED;
            auto context = std::make_unique<OpenContext>();
            context->path = utf8(file_name);
            if ((file_attributes & FILE_ATTRIBUTE_DIRECTORY) || (create_options & 0x00000001U))
            {
                state(fs)->io_client.make_directory(context->path);
                context->directory = true;
            }
            else
            {
                const auto access = (granted_access & (GENERIC_READ | FILE_READ_DATA))
                    ? savlink::fsproto::AccessMode::read_write
                    : savlink::fsproto::AccessMode::write;
                context->writable = true;
                context->remote_handle = state(fs)->io_client.open({
                    context->path, access, savlink::fsproto::CreateMode::create_new});
                context->session_generation = state(fs)->io_client.session_generation();
            }
            const auto metadata = state(fs)->stat_fresh(context->path);
            context->size = metadata.size;
            fill_file_info(metadata, info);
            *file_context = context.release();
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error)
        {
            trace_callback((std::string("CreateError: ") + error.what()).c_str());
            return map_exception(error);
        }
    }

    VOID cleanup_remote(FSP_FILE_SYSTEM* fs, PVOID file_context, PWSTR, ULONG flags)
    {
        auto* context = static_cast<OpenContext*>(file_context);
        if (!context || !state(fs)->writable || !(flags & FspCleanupDelete)) return;
        try { state(fs)->io_client.remove(context->path, false); state(fs)->invalidate(); }
        catch (...) {}
    }

    VOID close_remote(FSP_FILE_SYSTEM* fs, PVOID file_context)
    {
        std::unique_ptr<OpenContext> context(static_cast<OpenContext*>(file_context));
        if (!context) return;
        if (context->dir_buffer)
            FspFileSystemDeleteDirectoryBuffer(&context->dir_buffer);
        if (!context->directory && context->remote_handle &&
            context->session_generation == state(fs)->io_client.session_generation())
        {
            try { state(fs)->io_client.close(context->remote_handle); }
            catch (...) {}
        }
        if (!context->directory) {
            for (std::size_t i = 0; i < context->read_handles.size(); ++i) {
                if (!context->read_handles[i] || !state(fs)->read_clients[i]) continue;
                if (context->read_generations[i] != state(fs)->read_clients[i]->session_generation()) continue;
                try { state(fs)->read_clients[i]->close(context->read_handles[i]); }
                catch (...) {}
            }
        }
    }

    NTSTATUS read_remote(FSP_FILE_SYSTEM* fs, PVOID file_context, PVOID buffer,
        UINT64 offset, ULONG length, PULONG transferred)
    {
        trace_callback("Read");
        try
        {
            auto* context = static_cast<OpenContext*>(file_context);
            if (!context || context->directory) return STATUS_FILE_IS_A_DIRECTORY;
            std::lock_guard read_lock(context->read_mutex);
            *transferred = 0;
            if (length == 0) return STATUS_SUCCESS;
            // The file size was captured by OPEN/WRITE. Do not issue a separate STAT RPC
            // for every READ: that doubles round trips and can stall Explorer/media reads.
            if (offset >= context->size) return STATUS_END_OF_FILE;

            // WinFsp commonly asks for a full cache-sized block (for example 4096 bytes)
            // even when fewer bytes remain in the remote file. READ must stop at EOF.
            const auto available = context->size - offset;
            // WinFsp may request many MiB in one callback. The protocol limit applies
            // to each remote slice, not to the complete Windows read. The cache loop
            // below fills the caller's buffer across as many slices as necessary.
            const auto bounded_length = static_cast<std::uint32_t>(
                std::min<std::uint64_t>(length, available));
            if (bounded_length == 0) return STATUS_END_OF_FILE;

            auto& client = state(fs)->io_client;
            std::vector<std::uint8_t> bytes;
            refresh_handle(state(fs), context);
            for (int attempt = 0; attempt < 2; ++attempt)
            {
                if (!context->writable &&
                    (!context->remote_handle || context->session_generation != client.session_generation()))
                {
                    context->remote_handle = client.open({
                        context->path,
                        savlink::fsproto::AccessMode::read,
                        savlink::fsproto::CreateMode::open_existing});
                    context->session_generation = client.session_generation();
                }

                try
                {
                    bytes.clear();
                    bytes.reserve(bounded_length);
                    const auto cache_block_size = state(fs)->block_cache.block_size();
                    std::uint64_t current_offset = offset;
                    std::uint32_t remaining = bounded_length;
                    while (remaining != 0) {
                        const auto block_offset = (current_offset / cache_block_size) * cache_block_size;
                        const auto worker_index = static_cast<std::size_t>((block_offset / cache_block_size) % 4U);
                        auto* mount = state(fs);
                        const auto block = mount->block_cache.get(
                            context->path, block_offset,
                            [&](const std::string&, std::uint64_t fetch_offset, std::size_t block_length) {
                                auto& worker = *mount->read_clients[worker_index];
                                auto& worker_handle = context->read_handles[worker_index];
                                auto& worker_generation = context->read_generations[worker_index];
                                if (!worker_handle || !worker.handle_is_current(worker_handle)) {
                                    worker_handle = worker.open({context->path,
                                        savlink::fsproto::AccessMode::read,
                                        savlink::fsproto::CreateMode::open_existing});
                                    worker_generation = worker.session_generation();
                                }
                                const auto available_block = context->size > fetch_offset
                                    ? context->size - fetch_offset : 0;
                                const auto fetch_length = static_cast<std::uint32_t>(
                                    std::min<std::uint64_t>(block_length, available_block));
                                if (fetch_length == 0) return std::make_shared<std::vector<std::uint8_t>>();
                                trace_callback((std::string("ReadWorker[") + std::to_string(worker_index) + "] gen=" +
                                    std::to_string(worker_generation) + " offset=" + std::to_string(fetch_offset) +
                                    " length=" + std::to_string(fetch_length)).c_str());
                                return std::make_shared<std::vector<std::uint8_t>>(
                                    worker.read(worker_handle, fetch_offset, fetch_length));
                            });
                        const auto buffer_offset = static_cast<std::size_t>(current_offset - block_offset);
                        if (!block || buffer_offset >= block->size()) return STATUS_END_OF_FILE;
                        const auto copy_length = std::min<std::size_t>(
                            remaining, block->size() - buffer_offset);
                        bytes.insert(bytes.end(),
                            block->begin() + static_cast<std::ptrdiff_t>(buffer_offset),
                            block->begin() + static_cast<std::ptrdiff_t>(buffer_offset + copy_length));
                        current_offset += copy_length;
                        remaining -= static_cast<std::uint32_t>(copy_length);
                    }
                    context->next_read_offset = offset + bytes.size();
                    const auto next_offset = ((offset / cache_block_size) + 1) * cache_block_size;
                    if (next_offset < context->size) {
                        auto* mount = state(fs);
                        const auto path = context->path;
                        state(fs)->block_cache.prefetch(path, next_offset,
                            [mount, path](const std::string&, std::uint64_t prefetch_offset, std::size_t prefetch_length) {
                                const auto handle = mount->io_client.open({path,
                                    savlink::fsproto::AccessMode::read,
                                    savlink::fsproto::CreateMode::open_existing});
                                try {
                                    auto bytes = mount->io_client.read(handle, prefetch_offset,
                                        static_cast<std::uint32_t>(prefetch_length));
                                    mount->io_client.close(handle);
                                    return std::make_shared<std::vector<std::uint8_t>>(std::move(bytes));
                                } catch (...) {
                                    try { mount->io_client.close(handle); } catch (...) {}
                                    throw;
                                }
                            });
                    }
                    break;
                }
                catch (const std::exception& read_error)
                {
                    if (attempt == 0 && !context->writable && is_stale_handle_error(read_error.what()))
                    {
                        context->remote_handle = 0;
                        continue;
                    }
                    throw;
                }
            }

            if (bytes.empty()) return STATUS_END_OF_FILE;
            std::memcpy(buffer, bytes.data(), bytes.size());
            *transferred = static_cast<ULONG>(bytes.size());
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error)
        {
            trace_callback((std::string("ReadError: ") + error.what()).c_str());
            return map_exception(error);
        }
    }

    NTSTATUS overwrite_remote(FSP_FILE_SYSTEM* fs, PVOID file_context, UINT32,
        BOOLEAN, UINT64, FSP_FSCTL_FILE_INFO* info)
    {
        try
        {
            if (!state(fs)->writable) return STATUS_MEDIA_WRITE_PROTECTED;
            auto* context = static_cast<OpenContext*>(file_context);
            if (!context || context->directory) return STATUS_FILE_IS_A_DIRECTORY;
            if (context->remote_handle &&
                context->session_generation == state(fs)->io_client.session_generation())
                state(fs)->io_client.close(context->remote_handle);
            context->writable = true;
            context->remote_handle = state(fs)->io_client.open({context->path,
                savlink::fsproto::AccessMode::read_write,
                savlink::fsproto::CreateMode::create_always});
            context->session_generation = state(fs)->io_client.session_generation();
            const auto metadata = state(fs)->stat_fresh(context->path);
            context->size = metadata.size;
            fill_file_info(metadata, info);
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error) { return map_exception(error); }
    }

    NTSTATUS write_remote(FSP_FILE_SYSTEM* fs, PVOID file_context, PVOID buffer,
        UINT64 offset, ULONG length, BOOLEAN write_to_eof, BOOLEAN constrained_io,
        PULONG transferred, FSP_FSCTL_FILE_INFO* info)
    {
        try
        {
            if (!state(fs)->writable) return STATUS_MEDIA_WRITE_PROTECTED;
            auto* context = static_cast<OpenContext*>(file_context);
            if (!context || context->directory) return STATUS_FILE_IS_A_DIRECTORY;
            *transferred = 0;
            if (constrained_io)
            {
                const auto current = state(fs)->stat_fresh(context->path).size;
                context->size = current;
                if (offset >= current)
                {
                    if (info) fill_file_info(state(fs)->stat_fresh(context->path), info);
                    return STATUS_SUCCESS;
                }
                length = static_cast<ULONG>(std::min<std::uint64_t>(length, current - offset));
            }
            else if (write_to_eof)
            {
                offset = state(fs)->stat_fresh(context->path).size;
            }
            std::vector<std::uint8_t> bytes(length);
            if (length) std::memcpy(bytes.data(), buffer, length);
            refresh_handle(state(fs), context);
            *transferred = state(fs)->io_client.write(context->remote_handle, offset, bytes);
            const auto metadata = state(fs)->stat_fresh(context->path);
            context->size = metadata.size;
            fill_file_info(metadata, info);
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error) { return map_exception(error); }
    }

    NTSTATUS flush_remote(FSP_FILE_SYSTEM* fs, PVOID file_context, FSP_FSCTL_FILE_INFO* info)
    {
        try
        {
            if (file_context)
            {
                auto* context = static_cast<OpenContext*>(file_context);
                if (state(fs)->writable && !context->directory && context->writable)
                {
                    refresh_handle(state(fs), context);
                    state(fs)->io_client.flush(context->remote_handle);
                }
                if (info) fill_file_info(state(fs)->stat_fresh(context->path), info);
            }
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error) { return map_exception(error); }
    }

    NTSTATUS get_file_info(FSP_FILE_SYSTEM* fs, PVOID file_context, FSP_FSCTL_FILE_INFO* info)
    {
        trace_callback("GetFileInfo");
        try
        {
            auto* context = static_cast<OpenContext*>(file_context);
            if (!context) return STATUS_INVALID_PARAMETER;
            fill_file_info(state(fs)->stat_cached(context->path), info);
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error) { return map_exception(error); }
    }

    NTSTATUS get_security(FSP_FILE_SYSTEM* fs, PVOID, PSECURITY_DESCRIPTOR security,
        SIZE_T* security_size)
    {
        if (!security_size) return STATUS_INVALID_PARAMETER;
        const wchar_t* sddl = state(fs)->writable ? L"D:P(A;;FA;;;WD)" : L"D:P(A;;FR;;;WD)";
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &descriptor, nullptr))
            return FspNtStatusFromWin32(GetLastError());
        const auto required = static_cast<SIZE_T>(GetSecurityDescriptorLength(descriptor));
        if (*security_size < required)
        {
            *security_size = required;
            LocalFree(descriptor);
            return STATUS_BUFFER_OVERFLOW;
        }
        *security_size = required;
        if (security) std::memcpy(security, descriptor, required);
        LocalFree(descriptor);
        return STATUS_SUCCESS;
    }

    NTSTATUS set_security_readonly(FSP_FILE_SYSTEM*, PVOID, SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR)
    {
        return STATUS_MEDIA_WRITE_PROTECTED;
    }

    NTSTATUS set_basic_info_remote(FSP_FILE_SYSTEM* fs, PVOID file_context, UINT32, UINT64, UINT64,
        UINT64, UINT64, FSP_FSCTL_FILE_INFO* info)
    {
        if (!state(fs)->writable) return STATUS_MEDIA_WRITE_PROTECTED;
        try
        {
            auto* context = static_cast<OpenContext*>(file_context);
            if (context && info)
            {
                const auto metadata = state(fs)->stat_fresh(context->path);
                context->size = metadata.size;
                fill_file_info(metadata, info);
            }
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error) { return map_exception(error); }
    }

    NTSTATUS set_file_size_remote(FSP_FILE_SYSTEM* fs, PVOID file_context, UINT64 size,
        BOOLEAN, FSP_FSCTL_FILE_INFO* info)
    {
        try
        {
            if (!state(fs)->writable) return STATUS_MEDIA_WRITE_PROTECTED;
            auto* context = static_cast<OpenContext*>(file_context);
            if (!context || context->directory) return STATUS_FILE_IS_A_DIRECTORY;
            const auto current = state(fs)->stat_fresh(context->path).size;
            if (size == 0 && current != 0)
            {
                if (context->remote_handle &&
                    context->session_generation == state(fs)->io_client.session_generation())
                    state(fs)->io_client.close(context->remote_handle);
                context->remote_handle = state(fs)->io_client.open({context->path,
                    savlink::fsproto::AccessMode::read_write,
                    savlink::fsproto::CreateMode::truncate_existing});
                context->session_generation = state(fs)->io_client.session_generation();
            }
            else if (size > current)
            {
                std::vector<std::uint8_t> tail{0};
                refresh_handle(state(fs), context);
                (void)state(fs)->io_client.write(context->remote_handle, size - 1, tail);
            }
            else if (size < current)
                return STATUS_NOT_SUPPORTED;
            const auto metadata = state(fs)->stat_fresh(context->path);
            context->size = metadata.size;
            fill_file_info(metadata, info);
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error) { return map_exception(error); }
    }

    NTSTATUS can_delete_remote(FSP_FILE_SYSTEM* fs, PVOID file_context, PWSTR)
    {
        try
        {
            if (!state(fs)->writable) return STATUS_MEDIA_WRITE_PROTECTED;
            auto* context = static_cast<OpenContext*>(file_context);
            if (!context) return STATUS_INVALID_PARAMETER;
            const auto metadata = state(fs)->stat_fresh(context->path);
            if (metadata.type == savlink::fsproto::EntryType::directory &&
                !(state(fs)->invalidate(context->path), state(fs)->list_cached(context->path)).empty()) return STATUS_DIRECTORY_NOT_EMPTY;
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error) { return map_exception(error); }
    }

    NTSTATUS rename_remote(FSP_FILE_SYSTEM* fs, PVOID file_context, PWSTR file_name,
        PWSTR new_file_name, BOOLEAN replace_if_exists)
    {
        try
        {
            if (!state(fs)->writable) return STATUS_MEDIA_WRITE_PROTECTED;
            auto* context = static_cast<OpenContext*>(file_context);
            if (!context) return STATUS_INVALID_PARAMETER;
            const auto destination = utf8(new_file_name);
            state(fs)->io_client.rename(context->path, destination, replace_if_exists != FALSE);
            context->path = destination;
            state(fs)->invalidate();
            (void)file_name;
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error) { return map_exception(error); }
    }

    NTSTATUS read_directory(FSP_FILE_SYSTEM* fs, PVOID file_context,
        PWSTR, PWSTR marker, PVOID buffer, ULONG length, PULONG transferred)
    {
        trace_callback("ReadDirectory");
        *transferred = 0;
        auto* context = static_cast<OpenContext*>(file_context);
        if (!context || !context->directory) return STATUS_NOT_A_DIRECTORY;

        NTSTATUS status = STATUS_SUCCESS;
        if (FspFileSystemAcquireDirectoryBuffer(&context->dir_buffer, marker == nullptr, &status))
        {
            try
            {
                const auto entries = state(fs)->list_cached(context->path);
                for (const auto& entry : entries)
                {
                    const auto name = wide(entry.name);
                    const auto bytes = name.size() * sizeof(wchar_t);
                    std::vector<std::uint8_t> storage(sizeof(FSP_FSCTL_DIR_INFO) + bytes);
                    auto* dir_info = reinterpret_cast<FSP_FSCTL_DIR_INFO*>(storage.data());
                    std::memset(storage.data(), 0, storage.size());
                    dir_info->Size = static_cast<UINT16>(sizeof(FSP_FSCTL_DIR_INFO) + bytes);
                    fill_file_info(entry.metadata, &dir_info->FileInfo);
                    if (bytes) std::memcpy(dir_info->FileNameBuf, name.data(), bytes);
                    if (!FspFileSystemFillDirectoryBuffer(&context->dir_buffer, dir_info, &status))
                        break;
                }
            }
            catch (const std::exception& error)
            {
                trace_callback((std::string("ReadDirectoryError: ") + error.what()).c_str());
                status = map_exception(error);
            }
            FspFileSystemReleaseDirectoryBuffer(&context->dir_buffer);
        }

        if (!NT_SUCCESS(status)) return status;
        FspFileSystemReadDirectoryBuffer(&context->dir_buffer, marker, buffer, length, transferred);
        return STATUS_SUCCESS;
    }

    NTSTATUS get_dir_info_by_name(FSP_FILE_SYSTEM* fs, PVOID parent_context,
        PWSTR file_name, FSP_FSCTL_DIR_INFO* dir_info)
    {
        trace_callback("GetDirInfoByName");
        try
        {
            auto* parent = static_cast<OpenContext*>(parent_context);
            if (!parent || !parent->directory) return STATUS_NOT_A_DIRECTORY;
            const auto path = join_path(parent->path, file_name);
            const auto metadata = state(fs)->stat_cached(path);
            const auto name = std::wstring(file_name);
            const auto bytes = name.size() * sizeof(wchar_t);
            std::memset(dir_info, 0, sizeof(FSP_FSCTL_DIR_INFO));
            dir_info->Size = static_cast<UINT16>(sizeof(FSP_FSCTL_DIR_INFO) + bytes);
            fill_file_info(metadata, &dir_info->FileInfo);
            std::memcpy(dir_info->FileNameBuf, name.data(), bytes);
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error) { return map_exception(error); }
    }

    FSP_FILE_SYSTEM_INTERFACE make_interface()
    {
        FSP_FILE_SYSTEM_INTERFACE interface{};
        interface.GetVolumeInfo = get_volume_info;
        interface.SetVolumeLabel = set_volume_label;
        interface.GetSecurityByName = get_security_by_name;
        interface.Create = create_remote;
        interface.Open = open_remote;
        interface.Overwrite = overwrite_remote;
        interface.Cleanup = cleanup_remote;
        interface.Close = close_remote;
        interface.Read = read_remote;
        interface.Write = write_remote;
        interface.Flush = flush_remote;
        interface.GetFileInfo = get_file_info;
        interface.SetBasicInfo = set_basic_info_remote;
        interface.SetFileSize = set_file_size_remote;
        interface.CanDelete = can_delete_remote;
        interface.Rename = rename_remote;
        interface.GetSecurity = get_security;
        interface.SetSecurity = set_security_readonly;
        interface.ReadDirectory = read_directory;
        interface.GetDirInfoByName = get_dir_info_by_name;
        return interface;
    }
}

namespace
{
    struct MountConfig
    {
        std::string host;
        std::uint16_t port{};
        std::wstring mount_point;
        bool writable{};
        std::wstring stop_event_name;
        std::unique_ptr<MountState> state;
        std::unique_ptr<FSP_FILE_SYSTEM_INTERFACE> interface;
        FSP_FILE_SYSTEM* file_system{};
    };

    NTSTATUS service_start(FSP_SERVICE* service, ULONG, PWSTR*)
    {
        trace_callback("ServiceStart");
        auto* config = static_cast<MountConfig*>(service->UserContext);
        try
        {
            config->state = std::make_unique<MountState>(config->host.c_str(), config->port, config->writable);
            config->interface = std::make_unique<FSP_FILE_SYSTEM_INTERFACE>(make_interface());

            FSP_FSCTL_VOLUME_PARAMS params{};
            params.Version = sizeof(params);
            params.SectorSize = 512;
            params.SectorsPerAllocationUnit = 8;
            params.MaxComponentLength = 255;
            params.VolumeSerialNumber = 0x5341564c;
            FILETIME volume_creation_time{};
            GetSystemTimeAsFileTime(&volume_creation_time);
            params.VolumeCreationTime =
                (static_cast<UINT64>(volume_creation_time.dwHighDateTime) << 32) |
                volume_creation_time.dwLowDateTime;
            params.FileInfoTimeout = 1000;
            params.CaseSensitiveSearch = 0;
            params.CasePreservedNames = 1;
            params.UnicodeOnDisk = 1;
            params.PersistentAcls = 0;
            params.FlushAndPurgeOnCleanup = 1;
            params.UmFileContextIsUserContext2 = 1;
            params.AllowOpenInKernelMode = config->writable ? 0 : 1;
            wcscpy_s(params.FileSystemName, std::size(params.FileSystemName), L"SavLink");

            PWSTR device_path = const_cast<PWSTR>(L"" FSP_FSCTL_DISK_DEVICE_NAME);
            NTSTATUS status = FspFileSystemCreate(device_path, &params,
                config->interface.get(), &config->file_system);
            if (!NT_SUCCESS(status)) return status;
            trace_callback("FspFileSystemCreate:success");
            if (GetEnvironmentVariableW(L"SAVLINK_DEBUG", nullptr, 0)) debug_log_handle = CreateFileW(
                L"winfsp-live-debug.log",
                FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (debug_log_handle != INVALID_HANDLE_VALUE)
            {
                FspDebugLogSetHandle(debug_log_handle);
                FspFileSystemSetDebugLog(config->file_system, 0xffffffff);
            }
            config->file_system->UserContext = config->state.get();
            status = FspFileSystemSetMountPoint(config->file_system,
                const_cast<PWSTR>(config->mount_point.c_str()));
            if (!NT_SUCCESS(status)) return status;
            trace_callback("SetMountPoint:success");

            status = FspFileSystemStartDispatcher(config->file_system, 0);
            if (!NT_SUCCESS(status)) return status;
            trace_callback("StartDispatcher:success");
            NTSTATUS dispatcher_result = STATUS_SUCCESS;
            FspFileSystemGetDispatcherResult(config->file_system, &dispatcher_result);
            FspDebugLog("SavLink dispatcher: threads=%lu result=%08lx",
                config->file_system->DispatcherThreadCount, dispatcher_result);
            FspDebugLog("SavLink interface: present=%u GetVolumeInfo=%u Create=%u Open=%u",
                config->file_system->Interface != nullptr,
                config->file_system->Interface && config->file_system->Interface->GetVolumeInfo != nullptr,
                config->file_system->Interface && config->file_system->Interface->Create != nullptr,
                config->file_system->Interface && config->file_system->Interface->Open != nullptr);
            trace_callback((std::string("DispatcherThreads=") +
                std::to_string(config->file_system->DispatcherThreadCount)).c_str());
            trace_callback(config->file_system->Interface ? "InterfacePointer:present" : "InterfacePointer:null");
            trace_callback(config->file_system->Interface && config->file_system->Interface->Create
                ? "CreateCallback:present" : "CreateCallback:null");
            if (debug_log_handle == INVALID_HANDLE_VALUE)
                trace_callback((std::string("DebugLogCreateError=") +
                    std::to_string(GetLastError())).c_str());

            std::cout << "SavLink " << (config->writable ? "writable" : "read-only")
                      << " remote share mounted at "
                      << utf8(const_cast<PWSTR>(config->mount_point.c_str())) << ":\n";
            std::cout << "Authenticated peer: " << config->host << "\n";
            std::cout << "Press ENTER to unmount safely.\n" << std::flush;
            if (!config->stop_event_name.empty())
            {
                const auto event_name = config->stop_event_name;
                std::thread([service, event_name]
                {
                    HANDLE stop_event = OpenEventW(SYNCHRONIZE, FALSE, event_name.c_str());
                    if (stop_event)
                    {
                        WaitForSingleObject(stop_event, INFINITE);
                        CloseHandle(stop_event);
                        FspServiceStop(service);
                    }
                }).detach();
            }
            else if (FspServiceIsInteractive())
            {
                std::thread([service]
                {
                    std::string line;
                    std::getline(std::cin, line);
                    FspServiceStop(service);
                }).detach();
            }
            return STATUS_SUCCESS;
        }
        catch (const std::exception& error)
        {
            trace_callback((std::string("ServiceStartError: ") + error.what()).c_str());
            return STATUS_UNSUCCESSFUL;
        }
    }

    NTSTATUS service_stop(FSP_SERVICE* service)
    {
        auto* config = static_cast<MountConfig*>(service->UserContext);
        if (config->file_system)
        {
            FspFileSystemStopDispatcher(config->file_system);
            FspFileSystemRemoveMountPoint(config->file_system);
            FspFileSystemDelete(config->file_system);
            config->file_system = nullptr;
        }
        config->interface.reset();
        config->state.reset();
        if (debug_log_handle != INVALID_HANDLE_VALUE)
        {
            CloseHandle(debug_log_handle);
            debug_log_handle = INVALID_HANDLE_VALUE;
        }
        return STATUS_SUCCESS;
    }
}

namespace savlink::winfsp
{
    void run_remote_mount(const char* host, std::uint16_t port,
                          const std::wstring& mount_point, bool writable,
                          const std::wstring& stop_event_name)
    {
        const auto load_status = FspLoad(0);
        if (!NT_SUCCESS(load_status))
            throw std::runtime_error("Could not load WinFsp runtime: " + std::to_string(load_status));

        MountConfig config;
        config.host = host;
        config.port = port;
        config.mount_point = mount_point;
        config.writable = writable;
        config.stop_event_name = stop_event_name;
        // Each mounted drive runs in its own worker process and therefore needs
        // a distinct WinFsp service identity for independent lifecycle control.
        std::wstring service_name=L"SavLink-";
        if(!mount_point.empty()) service_name.push_back(mount_point.front());
        const ULONG exit_code = FspServiceRunEx(
            service_name.data(), service_start, service_stop, nullptr, &config);
        if (exit_code != ERROR_SUCCESS)
            throw std::runtime_error("WinFsp service host exited with code " + std::to_string(exit_code));
    }
}
