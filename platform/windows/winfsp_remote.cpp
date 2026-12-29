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
#include <cstdio>
#include <cstdint>
#include <condition_variable>
#include <cstring>
#include <iostream>
#include <fstream>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

namespace
{
    HANDLE debug_log_handle = INVALID_HANDLE_VALUE;

    void service_start_log(const std::string& message) noexcept
    {
        static std::mutex log_mutex;
        try
        {
            std::lock_guard<std::mutex> lock(log_mutex);
            std::cout << "[WinFspStartup] " << message << std::endl;
        }
        catch (...) {}
    }

    void service_start_status(const char* operation, NTSTATUS status) noexcept
    {
        try
        {
            char value[32]{};
            std::snprintf(value, sizeof(value), "0x%08lX", static_cast<unsigned long>(status));
            service_start_log(std::string(operation) + " returned NTSTATUS " + value);
        }
        catch (...) {}
    }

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

    struct OpenContext
    {
        std::uint64_t next_read_offset{};
        std::uint64_t read_ahead_generation{};
        std::string path;
        std::uint64_t remote_handle{};
        std::array<std::uint64_t, 4> read_handles{};
        std::array<std::uint64_t, 4> read_generations{};
        std::uint64_t size{};
        std::int64_t modified_unix_ns{};
        std::uint64_t session_generation{};
        PVOID dir_buffer{};
        bool directory{};
        bool writable{};
        std::mutex read_mutex;
        std::uint64_t read_ahead_offset{};
        std::vector<std::uint8_t> read_ahead;
    };

    constexpr std::size_t read_worker_count = 4;
    // One worker is always left free for foreground reads.
    constexpr std::size_t max_running_prefetches = read_worker_count - 1;
    constexpr std::size_t max_queued_prefetches = 8;
    constexpr std::size_t prefetch_depth = 4;

    // A block the server answered with fewer bytes than the file should hold.
    // Thrown so that the cache never stores it.
    struct ShortBlock
    {
        std::vector<std::uint8_t> bytes;
    };

    // Each worker thread is the only user of its own TLS client for reads and of
    // the matching OpenContext::read_handles slot.
    class ReadScheduler
    {
    public:
        using Clients = std::array<std::unique_ptr<savlink::secure::RemoteFilesystemClient>, read_worker_count>;

        struct Segment
        {
            std::uint64_t block_offset{};
            std::size_t in_block{};
            std::size_t count{};
            std::size_t destination{};
            std::size_t copied{};
            bool done{};
        };

        struct Request
        {
            OpenContext* context{};
            std::string cache_key;
            std::uint8_t* output{};
            std::size_t block_size{};
            std::uint64_t file_size{};
            std::vector<Segment> segments;
        };

        ReadScheduler(Clients& clients, savlink::cache::BoundedBlockCache& cache)
            : clients_(clients), cache_(cache)
        {
            try {
                for (std::size_t i = 0; i < read_worker_count; ++i)
                    threads_[i] = std::thread([this, i] { run(i); });
            } catch (...) {
                stop();
                throw;
            }
        }

        ~ReadScheduler() { stop(); }
        ReadScheduler(const ReadScheduler&) = delete;
        ReadScheduler& operator=(const ReadScheduler&) = delete;

        // Returns only after no worker can touch the request again.
        // Segments left with done == false could not be fetched by any worker.
        void execute(Request& request)
        {
            std::list<Job> jobs;
            for (std::size_t i = 0; i < request.segments.size(); ++i)
                jobs.push_back({&request, i, 0U});
            std::unique_lock lock(mutex_);
            auto& pending = pending_[&request];
            pending = jobs.size();
            foreground_.splice(foreground_.end(), jobs);
            work_.notify_all();
            finished_.wait(lock, [&] { return pending == 0; });
            pending_.erase(&request);
        }

        void prefetch(const std::string& cache_key, const std::string& path,
                      std::uint64_t offset, std::size_t length)
        {
            std::lock_guard lock(mutex_);
            if (stopping_ || prefetch_.size() >= max_queued_prefetches) return;
            auto id = cache_key + '#' + std::to_string(offset);
            if (!prefetch_ids_.insert(id).second) return;
            prefetch_.push_back({std::move(id), cache_key, path, offset, length});
            work_.notify_all();
        }

    private:
        struct Job
        {
            Request* request{};
            std::size_t segment{};
            unsigned excluded{};
        };

        struct Prefetch
        {
            std::string id;
            std::string cache_key;
            std::string path;
            std::uint64_t offset{};
            std::size_t length{};
        };

        void stop() noexcept
        {
            {
                std::lock_guard lock(mutex_);
                stopping_ = true;
                prefetch_.clear();
            }
            work_.notify_all();
            for (auto& thread : threads_)
                if (thread.joinable()) thread.join();
        }

        std::list<Job>::iterator eligible(std::size_t worker)
        {
            return std::find_if(foreground_.begin(), foreground_.end(),
                [worker](const Job& job) { return !(job.excluded & (1U << worker)); });
        }

        void run(std::size_t worker)
        {
            for (;;) {
                std::list<Job> job;
                std::list<Prefetch> ahead;
                {
                    std::unique_lock lock(mutex_);
                    work_.wait(lock, [&] {
                        return stopping_ || eligible(worker) != foreground_.end() ||
                            (foreground_.empty() && !prefetch_.empty() &&
                             running_prefetches_ < max_running_prefetches);
                    });
                    if (stopping_) return;
                    const auto next = eligible(worker);
                    if (next != foreground_.end()) {
                        job.splice(job.end(), foreground_, next);
                    } else {
                        ahead.splice(ahead.end(), prefetch_, prefetch_.begin());
                        ++running_prefetches_;
                    }
                }
                if (!job.empty()) run_foreground(worker, job);
                else run_prefetch(worker, ahead.front());
            }
        }

        void run_foreground(std::size_t worker, std::list<Job>& job) noexcept
        {
            auto& item = job.front();
            auto& request = *item.request;
            auto& segment = request.segments[item.segment];
            // The second try reopens on a fresh session, which covers an idle
            // disconnect without involving another worker. A cache waiter can
            // inherit another worker's failed future; that must not invalidate
            // this worker's healthy handle or mark this worker as failed.
            bool worker_failed = false;
            for (int attempt = 0; attempt < 2 && !segment.done; ++attempt) {
                bool attempted_network = false;
                try {
                    fetch_segment(worker, request, segment, attempted_network);
                } catch (const std::exception& error) {
                    if (!attempted_network) break;
                    worker_failed = true;
                    try {
                        trace_callback((std::string("ReadWorker[") + std::to_string(worker) +
                            "] failed offset=" + std::to_string(segment.block_offset) + " " + error.what()).c_str());
                    } catch (...) {}
                    discard_handle(worker, request.context);
                } catch (...) {
                    if (!attempted_network) break;
                    worker_failed = true;
                    discard_handle(worker, request.context);
                }
            }
            std::lock_guard lock(mutex_);
            if (!segment.done) {
                if (worker_failed) item.excluded |= 1U << worker;
                if (item.excluded != (1U << read_worker_count) - 1U) {
                    foreground_.splice(foreground_.begin(), job);
                    work_.notify_all();
                    return;
                }
            }
            const auto entry = pending_.find(&request);
            if (--entry->second == 0) finished_.notify_all();
        }

        void discard_handle(std::size_t worker, OpenContext* context) noexcept
        {
            auto& handle = context->read_handles[worker];
            try {
                if (handle && clients_[worker]->handle_is_current(handle))
                    clients_[worker]->close(handle);
            } catch (...) {}
            handle = 0;
        }

        void fetch_segment(std::size_t worker, Request& request, Segment& segment,
                           bool& attempted_network)
        {
            auto* context = request.context;
            const auto copy = [&](const std::vector<std::uint8_t>& block) {
                const auto usable = block.size() > segment.in_block ? block.size() - segment.in_block : 0;
                segment.copied = std::min(segment.count, usable);
                if (segment.copied)
                    std::memcpy(request.output + segment.destination, block.data() + segment.in_block, segment.copied);
                segment.done = true;
            };
            try {
                const auto block = cache_.get(request.cache_key, segment.block_offset,
                    [&](const std::string&, std::uint64_t fetch_offset, std::size_t block_length) {
                        attempted_network = true;
                        auto& client = *clients_[worker];
                        auto& handle = context->read_handles[worker];
                        if (!handle || !client.handle_is_current(handle)) {
                            handle = client.open({context->path, savlink::fsproto::AccessMode::read,
                                savlink::fsproto::CreateMode::open_existing});
                            context->read_generations[worker] = client.session_generation();
                        }
                        const auto length = static_cast<std::uint32_t>(
                            std::min<std::uint64_t>(block_length, request.file_size - fetch_offset));
                        trace_fetch(worker, "begin", fetch_offset, length);
                        auto bytes = client.read(handle, fetch_offset, length);
                        trace_fetch(worker, "end", fetch_offset, length);
                        if (bytes.size() != length) throw ShortBlock{std::move(bytes)};
                        return std::make_shared<std::vector<std::uint8_t>>(std::move(bytes));
                    });
                copy(*block);
            } catch (const ShortBlock& short_block) {
                copy(short_block.bytes);
            }
        }

        static void trace_fetch(std::size_t worker, const char* phase,
                                std::uint64_t offset, std::size_t length)
        {
            if (!GetEnvironmentVariableW(L"SAVLINK_DEBUG", nullptr, 0)) return;
            const auto now = std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
            trace_callback((std::string("ReadWorker[") + std::to_string(worker) + "] " + phase +
                " offset=" + std::to_string(offset) + " length=" + std::to_string(length) +
                " us=" + std::to_string(now)).c_str());
        }

        // Prefetch opens its own short-lived handle so it never refers to an OpenContext.
        void run_prefetch(std::size_t worker, const Prefetch& ahead) noexcept
        {
            try {
                (void)cache_.get(ahead.cache_key, ahead.offset,
                    [&](const std::string&, std::uint64_t fetch_offset, std::size_t) {
                        auto& client = *clients_[worker];
                        const auto handle = client.open({ahead.path, savlink::fsproto::AccessMode::read,
                            savlink::fsproto::CreateMode::open_existing});
                        std::vector<std::uint8_t> bytes;
                        try {
                            trace_fetch(worker, "begin", fetch_offset, ahead.length);
                            bytes = client.read(handle, fetch_offset, static_cast<std::uint32_t>(ahead.length));
                            trace_fetch(worker, "end", fetch_offset, ahead.length);
                        } catch (...) {
                            try { client.close(handle); } catch (...) {}
                            throw;
                        }
                        try { client.close(handle); } catch (...) {}
                        if (bytes.size() != ahead.length) throw std::runtime_error("Short prefetch");
                        return std::make_shared<std::vector<std::uint8_t>>(std::move(bytes));
                    });
            } catch (const std::exception& error) {
                try {
                    trace_callback((std::string("ReadWorker[") + std::to_string(worker) +
                        "] prefetch failed offset=" + std::to_string(ahead.offset) + " " + error.what()).c_str());
                } catch (...) {}
            } catch (...) {}
            std::lock_guard lock(mutex_);
            --running_prefetches_;
            prefetch_ids_.erase(ahead.id);
            work_.notify_all();
        }

        Clients& clients_;
        savlink::cache::BoundedBlockCache& cache_;
        std::mutex mutex_;
        std::condition_variable work_;
        std::condition_variable finished_;
        std::list<Job> foreground_;
        std::list<Prefetch> prefetch_;
        std::unordered_set<std::string> prefetch_ids_;
        std::unordered_map<const Request*, std::size_t> pending_;
        std::size_t running_prefetches_{};
        bool stopping_{};
        std::array<std::thread, read_worker_count> threads_;
    };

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
        // Part of every block key: raised after any change made through this mount.
        std::atomic<std::uint64_t> content_epoch{1};
        ReadScheduler scheduler{read_clients, block_cache};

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

    // Bumps on scope exit so that a partly applied, failed change also counts.
    struct ContentChange
    {
        MountState* mount;
        ~ContentChange() { ++mount->content_epoch; }
    };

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
            context->modified_unix_ns = metadata.modified_unix_ns;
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
            const ContentChange change{state(fs)};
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
        const ContentChange change{state(fs)};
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

    // Last resort on the calling thread, used when no worker could fetch a block.
    void read_sequentially(MountState* mount, OpenContext* context,
                           ReadScheduler::Request& request, ReadScheduler::Segment& segment)
    {
        auto& client = mount->io_client;
        for (int attempt = 0;; ++attempt) {
            try {
                refresh_handle(mount, context);
                const auto bytes = client.read(context->remote_handle,
                    segment.block_offset + segment.in_block, static_cast<std::uint32_t>(segment.count));
                segment.copied = std::min(segment.count, bytes.size());
                if (segment.copied)
                    std::memcpy(request.output + segment.destination, bytes.data(), segment.copied);
                segment.done = true;
                return;
            } catch (const std::exception& error) {
                if (attempt != 0 || context->writable || !is_stale_handle_error(error.what())) throw;
                context->remote_handle = 0;
            }
        }
    }

    void schedule_read_ahead(MountState* mount, const OpenContext& context,
                             const ReadScheduler::Request& request)
    {
        const auto block_size = static_cast<std::uint64_t>(request.block_size);
        auto offset = request.segments.back().block_offset + block_size;
        for (std::size_t i = 0; i < prefetch_depth && offset < context.size; ++i, offset += block_size) {
            const auto length = static_cast<std::size_t>(std::min<std::uint64_t>(block_size, context.size - offset));
            mount->scheduler.prefetch(request.cache_key, context.path, offset, length);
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
            const auto bounded_length = static_cast<std::size_t>(
                std::min<std::uint64_t>(length, context->size - offset));

            auto* mount = state(fs);
            ReadScheduler::Request request;
            request.context = context;
            request.file_size = context->size;
            request.block_size = mount->block_cache.block_size();
            request.output = static_cast<std::uint8_t*>(buffer);
            request.cache_key = MountState::key(context->path) + '\n' +
                std::to_string(mount->content_epoch.load()) + ':' + std::to_string(context->size) + ':' +
                std::to_string(context->modified_unix_ns);
            for (std::size_t planned = 0; planned < bounded_length;) {
                const std::uint64_t position = offset + planned;
                ReadScheduler::Segment segment;
                segment.in_block = static_cast<std::size_t>(position % request.block_size);
                segment.block_offset = position - segment.in_block;
                segment.count = std::min(bounded_length - planned, request.block_size - segment.in_block);
                segment.destination = planned;
                planned += segment.count;
                request.segments.push_back(segment);
            }

            const bool sequential = offset <= context->next_read_offset + request.block_size &&
                context->next_read_offset <= offset + request.block_size;
            mount->scheduler.execute(request);

            std::size_t total = 0;
            for (auto& segment : request.segments) {
                if (!segment.done) read_sequentially(mount, context, request, segment);
                total += segment.copied;
                if (segment.copied < segment.count) break;
            }
            if (total == 0) return STATUS_END_OF_FILE;
            context->next_read_offset = offset + total;
            *transferred = static_cast<ULONG>(total);
            // Read-ahead is optional: failing to queue it must not fail this read.
            if (sequential) {
                try { schedule_read_ahead(mount, *context, request); } catch (...) {}
            }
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
            const ContentChange change{state(fs)};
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
            const ContentChange change{state(fs)};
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
            const ContentChange change{state(fs)};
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
            const ContentChange change{state(fs)};
            auto* context = static_cast<OpenContext*>(file_context);
            if (!context) return STATUS_INVALID_PARAMETER;
            const auto destination = utf8(new_file_name);
            std::lock_guard path_lock(context->read_mutex);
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
            service_start_log("service_start entered; mount point=" +
                utf8(const_cast<PWSTR>(config->mount_point.c_str())) +
                "; peer=" + config->host + ":" + std::to_string(config->port));
            service_start_log("MountState construction started");
            config->state = std::make_unique<MountState>(config->host.c_str(), config->port, config->writable);
            service_start_log("MountState construction succeeded");

            config->interface = std::make_unique<FSP_FILE_SYSTEM_INTERFACE>(make_interface());
            service_start_log("WinFsp callback interface created");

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
            service_start_log("Calling FspFileSystemCreate");
            NTSTATUS status = FspFileSystemCreate(device_path, &params,
                config->interface.get(), &config->file_system);
            service_start_status("FspFileSystemCreate", status);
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

            service_start_log("Calling FspFileSystemSetMountPoint");
            status = FspFileSystemSetMountPoint(config->file_system,
                const_cast<PWSTR>(config->mount_point.c_str()));
            service_start_status("FspFileSystemSetMountPoint", status);
            if (!NT_SUCCESS(status)) return status;
            trace_callback("SetMountPoint:success");

            service_start_log("Calling FspFileSystemStartDispatcher");
            status = FspFileSystemStartDispatcher(config->file_system, 0);
            service_start_status("FspFileSystemStartDispatcher", status);
            if (!NT_SUCCESS(status)) return status;
            trace_callback("StartDispatcher:success");

            NTSTATUS dispatcher_result = STATUS_SUCCESS;
            FspFileSystemGetDispatcherResult(config->file_system, &dispatcher_result);
            service_start_status("FspFileSystemGetDispatcherResult", dispatcher_result);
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
            service_start_log("WinFsp service startup completed");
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
            service_start_log(std::string("service_start threw std::exception: ") + error.what());
            trace_callback((std::string("ServiceStartError: ") + error.what()).c_str());
            return STATUS_UNSUCCESSFUL;
        }
        catch (...)
        {
            service_start_log("service_start threw an unknown exception");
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
        service_start_log("Loading WinFsp runtime");
        const auto load_status = FspLoad(0);
        service_start_status("FspLoad", load_status);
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
        service_start_log("Starting WinFsp service host; service=" +
            utf8(const_cast<PWSTR>(service_name.c_str())));
        const ULONG exit_code = FspServiceRunEx(
            service_name.data(), service_start, service_stop, nullptr, &config);
        char exit_status[32]{};
        std::snprintf(exit_status, sizeof(exit_status), "0x%08lX",
            static_cast<unsigned long>(exit_code));
        service_start_log("FspServiceRunEx returned " + std::to_string(exit_code) +
            " (" + exit_status + ")");
        if (exit_code != ERROR_SUCCESS)
            throw std::runtime_error("WinFsp service host exited with code " + std::to_string(exit_code));
    }
}
