#include "savlink/filesystem_service.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <string_view>
#include <limits>
#include <memory>
#include <stdexcept>
#include <system_error>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winternl.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#endif

namespace
{
    constexpr std::uint32_t max_read_size = 4U * 1024U * 1024U;
    constexpr std::uint32_t max_write_size = 1U * 1024U * 1024U;
    constexpr std::size_t max_directory_entries = 10000;

    std::filesystem::path parse_relative(const std::string& value)
    {
        if (value.find('\0') != std::string::npos)
            throw std::invalid_argument("Path contains a NUL byte");

        std::u8string utf8;
        utf8.reserve(value.size());
        for (const unsigned char byte : value)
            utf8.push_back(static_cast<char8_t>(byte));
        const std::filesystem::path path(utf8);
        if (path.empty())
            return path;
        if (path.is_absolute() || path.has_root_name() || path.has_root_directory())
            throw std::invalid_argument("Absolute paths are not allowed in a shared folder");

        for (const auto& component : path)
        {
            if (component == "." || component == "..")
                throw std::invalid_argument("Relative path traversal is not allowed");
        }
        return path;
    }

#ifndef _WIN32
    std::string filename_utf8(const std::filesystem::path& path)
    {
        const auto value = path.filename().u8string();
        return std::string(value.begin(), value.end());
    }

    int open_root_without_symlinks(const std::filesystem::path& absolute_root)
    {
        int current = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (current < 0)
            throw std::runtime_error("Could not open filesystem root descriptor");
        for (const auto& component : absolute_root.relative_path())
        {
            const auto name = component.native();
            if (name.empty() || name == ".") continue;
            const int next = ::openat(current, name.c_str(),
                O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
            const int saved_error = errno;
            ::close(current);
            if (next < 0)
                throw std::runtime_error("Could not safely pin approved share root (errno " +
                    std::to_string(saved_error) + ")");
            current = next;
        }
        struct stat info{};
        if (::fstat(current, &info) != 0 || !S_ISDIR(info.st_mode))
        {
            ::close(current);
            throw std::invalid_argument("Approved share root is not a real directory");
        }
        return current;
    }

    int open_relative_descriptor(int root_fd, const std::filesystem::path& relative,
                                 bool directory)
    {
        int current = ::fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
        if (current < 0)
            throw std::runtime_error("Could not duplicate approved share descriptor");
        if (relative.empty())
            return current;

        for (auto it = relative.begin(); it != relative.end(); ++it)
        {
            const auto name = it->native();
            if (name.empty() || name == "." || name == "..")
            {
                ::close(current);
                throw std::invalid_argument("Invalid path component");
            }
            const bool final = std::next(it) == relative.end();
            int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
            if (!final || directory) flags |= O_DIRECTORY;
            const int next = ::openat(current, name.c_str(), flags);
            const int saved_error = errno;
            ::close(current);
            if (next < 0)
                throw std::runtime_error("Could not safely open path beneath share root (errno " +
                    std::to_string(saved_error) + ")");
            current = next;
        }

        struct stat info{};
        if (::fstat(current, &info) != 0 ||
            (directory ? !S_ISDIR(info.st_mode) : !S_ISREG(info.st_mode)))
        {
            ::close(current);
            throw std::runtime_error(directory ? "LIST target is not a directory"
                                               : "READ target is not a regular file");
        }
        return current;
    }

    int open_relative_writable_file(int root_fd, const std::filesystem::path& relative,
                                    bool read_write, std::uint8_t disposition)
    {
        if (relative.empty()) throw std::invalid_argument("File path must identify a file");
        const auto parent_path = relative.parent_path();
        const int parent = open_relative_descriptor(root_fd, parent_path, true);
        const auto name = relative.filename().native();
        if (name.empty() || name == "." || name == "..")
        {
            ::close(parent);
            throw std::invalid_argument("Invalid file name");
        }
        int flags = (read_write ? O_RDWR : O_WRONLY) | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
        switch (disposition)
        {
        case 0: break;
        case 1: flags |= O_CREAT | O_EXCL; break;
        case 2: flags |= O_CREAT | O_TRUNC; break;
        case 3: flags |= O_CREAT; break;
        case 4: flags |= O_TRUNC; break;
        default: ::close(parent); throw std::invalid_argument("Invalid file create disposition");
        }
        const int fd = ::openat(parent, name.c_str(), flags, 0600);
        const int saved_error = errno;
        ::close(parent);
        if (fd < 0)
            throw std::runtime_error("Could not safely open or create file (errno " +
                std::to_string(saved_error) + ")");
        struct stat info{};
        if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode))
        {
            ::close(fd);
            throw std::runtime_error("Target is not a regular file");
        }
        return fd;
    }
#endif

#ifdef _WIN32
    using NtCreateFileFunction = NTSTATUS (NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    using NtSetInformationFileFunction = NTSTATUS (NTAPI*)(
        HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);

    class NativeFileApi
    {
    public:
        NativeFileApi()
        {
            const auto module = GetModuleHandleW(L"ntdll.dll");
            const FARPROC create_address = module ? GetProcAddress(module, "NtCreateFile") : nullptr;
            const FARPROC set_address = module ? GetProcAddress(module, "NtSetInformationFile") : nullptr;
            static_assert(sizeof(create_address) == sizeof(create_file));
            static_assert(sizeof(set_address) == sizeof(set_information));
            std::memcpy(&create_file, &create_address, sizeof(create_file));
            std::memcpy(&set_information, &set_address, sizeof(set_information));
            if (!create_file || !set_information)
                throw std::runtime_error("Required Windows native filesystem APIs are unavailable");
        }
        NtCreateFileFunction create_file{};
        NtSetInformationFileFunction set_information{};
    };

    NativeFileApi& native_file_api()
    {
        static NativeFileApi api;
        return api;
    }

    class UniqueHandle
    {
    public:
        explicit UniqueHandle(HANDLE value = INVALID_HANDLE_VALUE) : value_(value) {}
        ~UniqueHandle() { if (value_ && value_ != INVALID_HANDLE_VALUE) CloseHandle(value_); }
        UniqueHandle(const UniqueHandle&) = delete;
        UniqueHandle& operator=(const UniqueHandle&) = delete;
        UniqueHandle(UniqueHandle&& other) noexcept : value_(other.value_)
        { other.value_ = INVALID_HANDLE_VALUE; }
        UniqueHandle& operator=(UniqueHandle&& other) noexcept
        {
            if (this != &other)
            {
                if (value_ && value_ != INVALID_HANDLE_VALUE) CloseHandle(value_);
                value_ = other.value_;
                other.value_ = INVALID_HANDLE_VALUE;
            }
            return *this;
        }
        HANDLE get() const noexcept { return value_; }
        HANDLE release() noexcept
        {
            HANDLE result = value_;
            value_ = INVALID_HANDLE_VALUE;
            return result;
        }
    private:
        HANDLE value_;
    };

    std::string wide_to_utf8(const wchar_t* value, int chars)
    {
        if (chars <= 0) return {};
        const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
            value, chars, nullptr, 0, nullptr, nullptr);
        if (count <= 0) throw std::runtime_error("Could not encode directory name as UTF-8");
        std::string result(static_cast<std::size_t>(count), '\0');
        if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, chars,
            result.data(), count, nullptr, nullptr) != count)
            throw std::runtime_error("Could not encode directory name as UTF-8");
        return result;
    }

    UniqueHandle open_relative_handle(HANDLE root, const std::filesystem::path& relative,
                                       bool directory, ACCESS_MASK final_access = 0)
    {
        if (relative.empty())
        {
            HANDLE duplicate = INVALID_HANDLE_VALUE;
            if (!DuplicateHandle(GetCurrentProcess(), root, GetCurrentProcess(),
                &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS))
                throw std::runtime_error("Could not duplicate approved share handle");
            return UniqueHandle(duplicate);
        }

        UniqueHandle current;
        HANDLE parent = root;
        for (auto it = relative.begin(); it != relative.end(); ++it)
        {
            const std::wstring component = it->native();
            if (component.empty() || component.size() > 255)
                throw std::invalid_argument("Invalid Windows path component");

            UNICODE_STRING name{};
            name.Buffer = const_cast<PWSTR>(component.c_str());
            name.Length = static_cast<USHORT>(component.size() * sizeof(wchar_t));
            name.MaximumLength = name.Length;

            OBJECT_ATTRIBUTES attributes{};
            attributes.Length = sizeof(attributes);
            attributes.RootDirectory = parent;
            attributes.ObjectName = &name;
            attributes.Attributes = 0x00000040UL /* OBJ_CASE_INSENSITIVE */ |
                                   0x00001000UL /* OBJ_DONT_REPARSE */;

            IO_STATUS_BLOCK io{};
            HANDLE opened = INVALID_HANDLE_VALUE;
            const bool final = std::next(it) == relative.end();
            ULONG options = 0x00200000UL /* FILE_OPEN_REPARSE_POINT */ |
                            0x00000020UL /* FILE_SYNCHRONOUS_IO_NONALERT */;
            options |= final
                ? (directory ? 0x00000001UL /* FILE_DIRECTORY_FILE */
                             : 0x00000040UL /* FILE_NON_DIRECTORY_FILE */)
                : 0x00000001UL /* FILE_DIRECTORY_FILE */;

            const NTSTATUS status = native_file_api().create_file(
                &opened,
                FILE_READ_ATTRIBUTES | SYNCHRONIZE |
                    (final && final_access ? final_access :
                        (final && !directory ? FILE_READ_DATA
                            : (FILE_LIST_DIRECTORY | FILE_TRAVERSE))),
                &attributes, &io, nullptr, FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                1 /* FILE_OPEN */, options, nullptr, 0);

            if (status == static_cast<NTSTATUS>(0xC0000034L) ||
                status == static_cast<NTSTATUS>(0xC000003AL))
                throw std::runtime_error("Remote path not found");
            if (status == static_cast<NTSTATUS>(0xC0000022L))
                throw std::runtime_error("Access denied while opening a shared path");
            if (status < 0)
                throw std::runtime_error("Could not safely open a path component beneath the shared root");

            UniqueHandle next(opened);
            FILE_ATTRIBUTE_TAG_INFO tag{};
            if (!GetFileInformationByHandleEx(next.get(), FileAttributeTagInfo,
                &tag, sizeof(tag)))
                throw std::runtime_error("Could not inspect opened filesystem object");
            if ((tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                throw std::runtime_error("Reparse points are not permitted inside a SavLink share");

            current = std::move(next);
            parent = current.get();
        }
        return current;
    }

    void ensure_regular_file(HANDLE handle)
    {
        FILE_STANDARD_INFO info{};
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!GetFileInformationByHandleEx(handle, FileStandardInfo, &info, sizeof(info)) ||
            !GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &tag, sizeof(tag)))
            throw std::runtime_error("Could not inspect opened file");
        if (info.Directory || (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
            throw std::runtime_error("Target is not a regular non-reparse file");
    }

    UniqueHandle open_relative_file(HANDLE root, const std::filesystem::path& relative,
                                    ACCESS_MASK access, ULONG disposition)
    {
        if (relative.empty())
            throw std::invalid_argument("File path must identify a file");
        const auto parent_path = relative.parent_path();
        UniqueHandle parent = open_relative_handle(root, parent_path, true);
        const std::wstring component = relative.filename().native();
        if (component.empty() || component == L"." || component == L".." || component.size() > 255)
            throw std::invalid_argument("Invalid file name");

        UNICODE_STRING name{};
        name.Buffer = const_cast<PWSTR>(component.c_str());
        name.Length = static_cast<USHORT>(component.size() * sizeof(wchar_t));
        name.MaximumLength = name.Length;
        OBJECT_ATTRIBUTES attributes{};
        attributes.Length = sizeof(attributes);
        attributes.RootDirectory = parent.get();
        attributes.ObjectName = &name;
        attributes.Attributes = 0x00000040UL | 0x00001000UL;

        IO_STATUS_BLOCK io{};
        HANDLE opened = INVALID_HANDLE_VALUE;
        const NTSTATUS status = native_file_api().create_file(
            &opened, access | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &attributes, &io, nullptr, FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            disposition,
            0x00200000UL | 0x00000020UL | 0x00000040UL,
            nullptr, 0);
        if (status < 0)
            throw std::runtime_error("Could not safely open or create file beneath the approved share root");
        UniqueHandle result(opened);
        ensure_regular_file(result.get());
        return result;
    }
    UniqueHandle open_relative_namespace(HANDLE root, const std::filesystem::path& relative)
    {
        if (relative.empty())
            throw std::invalid_argument("The approved share root cannot be renamed or removed");
        UniqueHandle parent = open_relative_handle(root, relative.parent_path(), true);
        const std::wstring component = relative.filename().native();
        if (component.empty() || component == L"." || component == L".." || component.size() > 255)
            throw std::invalid_argument("Invalid filesystem object name");
        UNICODE_STRING name{};
        name.Buffer = const_cast<PWSTR>(component.c_str());
        name.Length = static_cast<USHORT>(component.size() * sizeof(wchar_t));
        name.MaximumLength = name.Length;
        OBJECT_ATTRIBUTES attributes{};
        attributes.Length = sizeof(attributes);
        attributes.RootDirectory = parent.get();
        attributes.ObjectName = &name;
        attributes.Attributes = 0x00000040UL | 0x00001000UL;
        IO_STATUS_BLOCK io{};
        HANDLE opened = INVALID_HANDLE_VALUE;
        const NTSTATUS status = native_file_api().create_file(
            &opened, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &attributes, &io, nullptr, FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            1 /* FILE_OPEN */,
            0x00200000UL /* FILE_OPEN_REPARSE_POINT */ |
                0x00000020UL /* FILE_SYNCHRONOUS_IO_NONALERT */,
            nullptr, 0);
        if (status == static_cast<NTSTATUS>(0xC0000034L) ||
            status == static_cast<NTSTATUS>(0xC000003AL))
            throw std::runtime_error("Remote path not found");
        if (status == static_cast<NTSTATUS>(0xC0000022L))
            throw std::runtime_error("Access denied while opening a shared path");
        if (status < 0)
            throw std::runtime_error("Could not safely open filesystem object for rename/remove");
        UniqueHandle result(opened);
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!GetFileInformationByHandleEx(result.get(), FileAttributeTagInfo, &tag, sizeof(tag)))
            throw std::runtime_error("Could not inspect filesystem object");
        if (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
            throw std::runtime_error("Reparse points cannot be renamed or removed through SavLink");
        return result;
    }
#endif
}

namespace savlink::filesystem
{
    ReadOnlyShare::ReadOnlyShare(std::filesystem::path root)
    {
        std::error_code error;
        root_ = std::filesystem::canonical(std::move(root), error);
        if (error || !std::filesystem::is_directory(root_))
            throw std::invalid_argument("Shared root must be an existing directory");

#ifdef _WIN32
        HANDLE handle = CreateFileW(root_.c_str(), FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (handle == INVALID_HANDLE_VALUE)
            throw std::runtime_error("Could not open approved share root");
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &tag, sizeof(tag)) ||
            !(tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
        {
            CloseHandle(handle);
            throw std::invalid_argument("Approved share root must be a real directory, not a reparse point");
        }
        root_handle_ = handle;
#else
        root_fd_ = open_root_without_symlinks(root_);
#endif
    }

    ReadOnlyShare::~ReadOnlyShare()
    {
        std::lock_guard lock(handles_mutex_);
        for (const auto& [id, opened] : handles_)
        {
            (void)id;
#ifdef _WIN32
            CloseHandle(reinterpret_cast<HANDLE>(opened.native));
#else
            ::close(static_cast<int>(opened.native));
#endif
        }
        handles_.clear();
#ifdef _WIN32
        if (root_handle_)
            CloseHandle(static_cast<HANDLE>(root_handle_));
#else
        if (root_fd_ >= 0)
            ::close(root_fd_);
#endif
    }

    bool ReadOnlyShare::is_within_root(const std::filesystem::path& candidate) const
    {
        auto root_it = root_.begin();
        auto candidate_it = candidate.begin();
        for (; root_it != root_.end(); ++root_it, ++candidate_it)
        {
            if (candidate_it == candidate.end())
                return false;
#ifdef _WIN32
            if (_wcsicmp(root_it->c_str(), candidate_it->c_str()) != 0)
                return false;
#else
            if (*root_it != *candidate_it)
                return false;
#endif
        }
        return true;
    }

    std::filesystem::path ReadOnlyShare::resolve_existing(
        const std::string& relative_path) const
    {
        const auto relative = parse_relative(relative_path);
        std::error_code error;
        const auto resolved = std::filesystem::canonical(root_ / relative, error);
        if (error)
            throw std::runtime_error("Requested path does not exist or cannot be accessed");
        if (!is_within_root(resolved))
            throw std::runtime_error("Requested path escapes the approved shared folder");
        return resolved;
    }

    std::vector<DirectoryEntry> ReadOnlyShare::list(
        const std::string& relative_directory) const
    {
        const auto relative = parse_relative(relative_directory);
#ifdef _WIN32
        UniqueHandle directory = open_relative_handle(
            static_cast<HANDLE>(root_handle_), relative, true);
        std::vector<DirectoryEntry> result;
        alignas(FILE_ID_BOTH_DIR_INFO) std::array<std::byte, 65536> buffer{};
        bool restart = true;
        for (;;)
        {
            const auto info_class = restart ? FileIdBothDirectoryRestartInfo : FileIdBothDirectoryInfo;
            restart = false;
            if (!GetFileInformationByHandleEx(directory.get(), info_class,
                buffer.data(), static_cast<DWORD>(buffer.size())))
            {
                const DWORD error = GetLastError();
                if (error == ERROR_NO_MORE_FILES) break;
                if (error == ERROR_FILE_NOT_FOUND) break;
                throw std::runtime_error("Could not enumerate opened shared directory");
            }

            auto* entry = reinterpret_cast<FILE_ID_BOTH_DIR_INFO*>(buffer.data());
            for (;;)
            {
                if (entry->FileNameLength % sizeof(wchar_t) != 0)
                    throw std::runtime_error("Windows returned malformed directory entry");
                const std::wstring_view name(entry->FileName,
                    entry->FileNameLength / sizeof(wchar_t));
                if (name != L"." && name != L"..")
                {
                    if (entry->FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                    {
                        // Do not expose symbolic links, junctions, or other reparse points.
                    }
                    else
                    {
                        DirectoryEntry item;
                        item.name = wide_to_utf8(name.data(), static_cast<int>(name.size()));
                        item.is_directory = (entry->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                        item.size = item.is_directory ? 0 :
                            static_cast<std::uint64_t>(entry->EndOfFile.QuadPart);
                        result.push_back(std::move(item));
                        if (result.size() > max_directory_entries)
                            throw std::length_error("Directory contains too many entries for one response");
                    }
                }
                if (entry->NextEntryOffset == 0) break;
                entry = reinterpret_cast<FILE_ID_BOTH_DIR_INFO*>(
                    reinterpret_cast<std::byte*>(entry) + entry->NextEntryOffset);
            }
        }
        std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) {
            return a.name < b.name;
        });
        return result;
#else
        const int directory_fd = open_relative_descriptor(root_fd_, relative, true);
        DIR* raw_directory = ::fdopendir(directory_fd);
        if (!raw_directory)
        {
            ::close(directory_fd);
            throw std::runtime_error("Could not enumerate opened shared directory");
        }
        std::unique_ptr<DIR, decltype(&::closedir)> directory(raw_directory, &::closedir);
        std::vector<DirectoryEntry> result;
        for (;;)
        {
            errno = 0;
            dirent* item = ::readdir(directory.get());
            if (!item)
            {
                if (errno != 0)
                    throw std::runtime_error("Could not finish enumerating shared directory");
                break;
            }
            const std::string_view name(item->d_name);
            if (name == "." || name == "..") continue;
            struct stat info{};
            if (::fstatat(::dirfd(directory.get()), item->d_name, &info, AT_SYMLINK_NOFOLLOW) != 0)
            {
                if (errno == ENOENT) continue;
                throw std::runtime_error("Could not inspect directory entry without following links");
            }
            if (S_ISLNK(info.st_mode) || (!S_ISDIR(info.st_mode) && !S_ISREG(info.st_mode)))
                continue;
            if (result.size() >= max_directory_entries)
                throw std::length_error("Directory contains too many entries for one response");
            DirectoryEntry entry;
            entry.name = item->d_name;
            entry.is_directory = S_ISDIR(info.st_mode);
            entry.size = entry.is_directory ? 0 : static_cast<std::uint64_t>(info.st_size);
            result.push_back(std::move(entry));
        }
        std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) {
            return a.name < b.name;
        });
        return result;
#endif
    }

    std::vector<std::uint8_t> ReadOnlyShare::read(
        const std::string& relative_file,
        std::uint64_t offset,
        std::uint32_t length) const
    {
        if (length > max_read_size)
            throw std::length_error("READ request exceeds the 4 MiB limit");
        const auto relative = parse_relative(relative_file);
        if (relative.empty())
            throw std::invalid_argument("READ path must identify a file");

#ifdef _WIN32
        UniqueHandle file = open_relative_handle(
            static_cast<HANDLE>(root_handle_), relative, false);
        ensure_regular_file(file.get());
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(file.get(), &size) || size.QuadPart < 0)
            throw std::runtime_error("Could not obtain opened file size");
        const auto file_size = static_cast<std::uint64_t>(size.QuadPart);
        if (offset > file_size || length > file_size - offset)
            throw std::out_of_range("READ range extends beyond end of file");
        if (offset > static_cast<std::uint64_t>(std::numeric_limits<LONGLONG>::max()))
            throw std::out_of_range("READ offset is not supported on this platform");
        LARGE_INTEGER position{};
        position.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(file.get(), position, nullptr, FILE_BEGIN))
            throw std::runtime_error("Could not seek to requested file offset");

        std::vector<std::uint8_t> bytes(length);
        std::size_t total = 0;
        while (total < bytes.size())
        {
            const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(
                bytes.size() - total, std::numeric_limits<DWORD>::max()));
            DWORD received = 0;
            if (!ReadFile(file.get(), bytes.data() + total, chunk, &received, nullptr) || received == 0)
                throw std::runtime_error("File changed or read was interrupted");
            total += received;
        }
        return bytes;
#else
        const int file_fd = open_relative_descriptor(root_fd_, relative, false);
        struct stat info{};
        if (::fstat(file_fd, &info) != 0 || info.st_size < 0)
        {
            ::close(file_fd);
            throw std::runtime_error("Could not inspect opened shared file");
        }
        const auto size = static_cast<std::uint64_t>(info.st_size);
        if (offset > size || length > size - offset)
        {
            ::close(file_fd);
            throw std::out_of_range("READ range extends beyond end of file");
        }
        if (offset > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max()))
        {
            ::close(file_fd);
            throw std::out_of_range("READ offset is not supported on this platform");
        }
        std::vector<std::uint8_t> bytes(length);
        std::size_t total = 0;
        while (total < bytes.size())
        {
            const auto position = static_cast<off_t>(offset + total);
            const ssize_t received = ::pread(file_fd, bytes.data() + total,
                bytes.size() - total, position);
            if (received < 0 && errno == EINTR) continue;
            if (received <= 0)
            {
                ::close(file_fd);
                throw std::runtime_error("File changed or read was interrupted");
            }
            total += static_cast<std::size_t>(received);
        }
        ::close(file_fd);
        return bytes;
#endif
    }

    std::uint64_t ReadOnlyShare::open_read(const std::string& relative_file)
    {
        const auto relative = parse_relative(relative_file);
        if (relative.empty())
            throw std::invalid_argument("OPEN path must identify a file");
#ifdef _WIN32
        UniqueHandle file = open_relative_handle(
            static_cast<HANDLE>(root_handle_), relative, false);
        ensure_regular_file(file.get());
        const auto raw = reinterpret_cast<std::intptr_t>(file.get());
        const auto owned = file.release();
#else
        const int owned = open_relative_descriptor(root_fd_, relative, false);
        const auto raw = static_cast<std::intptr_t>(owned);
#endif
        std::lock_guard lock(handles_mutex_);
        if (handles_.size() >= 128)
        {
#ifdef _WIN32
            CloseHandle(owned);
#else
            ::close(owned);
#endif
            throw std::length_error("Session open-handle limit reached");
        }
        if (next_handle_ == 0)
        {
#ifdef _WIN32
            CloseHandle(owned);
#else
            ::close(owned);
#endif
            throw std::overflow_error("Session handle identifier space exhausted");
        }
        const auto id = next_handle_++;
        handles_.emplace(id, OpenHandle{raw, true, false});
        return id;
    }

    std::uint64_t ReadOnlyShare::open_write(
        const std::string& relative_file, std::uint8_t disposition)
    {
        const auto relative = parse_relative(relative_file);
        if (relative.empty()) throw std::invalid_argument("OPEN path must identify a file");
#ifdef _WIN32
        static constexpr ULONG dispositions[] = {1UL, 2UL, 5UL, 3UL, 4UL};
        if (disposition > 4) throw std::invalid_argument("Invalid file create disposition");
        UniqueHandle file = open_relative_file(static_cast<HANDLE>(root_handle_), relative,
            FILE_WRITE_DATA, dispositions[disposition]);
        const auto raw = reinterpret_cast<std::intptr_t>(file.get());
        const auto owned = file.release();
#else
        const int owned = open_relative_writable_file(root_fd_, relative, false, disposition);
        const auto raw = static_cast<std::intptr_t>(owned);
#endif
        std::lock_guard lock(handles_mutex_);
        if (handles_.size() >= 128)
        {
#ifdef _WIN32
            CloseHandle(owned);
#else
            ::close(owned);
#endif
            throw std::length_error("Session open-handle limit reached");
        }
        if (next_handle_ == 0)
        {
#ifdef _WIN32
            CloseHandle(owned);
#else
            ::close(owned);
#endif
            throw std::overflow_error("Session handle identifier space exhausted");
        }
        const auto id = next_handle_++;
        handles_.emplace(id, OpenHandle{raw, false, true});
        return id;
    }

    std::uint64_t ReadOnlyShare::open_read_write(
        const std::string& relative_file, std::uint8_t disposition)
    {
        const auto relative = parse_relative(relative_file);
        if (relative.empty()) throw std::invalid_argument("OPEN path must identify a file");
#ifdef _WIN32
        static constexpr ULONG dispositions[] = {1UL, 2UL, 5UL, 3UL, 4UL};
        if (disposition > 4) throw std::invalid_argument("Invalid file create disposition");
        UniqueHandle file = open_relative_file(static_cast<HANDLE>(root_handle_), relative,
            FILE_READ_DATA | FILE_WRITE_DATA, dispositions[disposition]);
        const auto raw = reinterpret_cast<std::intptr_t>(file.get());
        const auto owned = file.release();
#else
        const int owned = open_relative_writable_file(root_fd_, relative, true, disposition);
        const auto raw = static_cast<std::intptr_t>(owned);
#endif
        std::lock_guard lock(handles_mutex_);
        if (handles_.size() >= 128)
        {
#ifdef _WIN32
            CloseHandle(owned);
#else
            ::close(owned);
#endif
            throw std::length_error("Session open-handle limit reached");
        }
        if (next_handle_ == 0)
        {
#ifdef _WIN32
            CloseHandle(owned);
#else
            ::close(owned);
#endif
            throw std::overflow_error("Session handle identifier space exhausted");
        }
        const auto id = next_handle_++;
        handles_.emplace(id, OpenHandle{raw, true, true});
        return id;
    }

    std::uint32_t ReadOnlyShare::write_handle(
        std::uint64_t handle, std::uint64_t offset, const std::vector<std::uint8_t>& bytes)
    {
        if (bytes.size() > max_write_size)
            throw std::length_error("WRITE request exceeds the 1 MiB limit");
        if (offset > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
            bytes.size() > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) - offset)
            throw std::out_of_range("WRITE offset is not supported on this platform");
        std::lock_guard lock(handles_mutex_);
        const auto found = handles_.find(handle);
        if (found == handles_.end()) throw std::invalid_argument("Unknown or closed session file handle");
        if (!found->second.writable) throw std::runtime_error("File handle does not permit writing");
#ifdef _WIN32
        HANDLE file = reinterpret_cast<HANDLE>(found->second.native);
        LARGE_INTEGER position{};
        position.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(file, position, nullptr, FILE_BEGIN))
            throw std::runtime_error("Could not seek to requested write offset");
        std::size_t total = 0;
        while (total < bytes.size())
        {
            DWORD written = 0;
            const DWORD wanted = static_cast<DWORD>(std::min<std::size_t>(
                bytes.size() - total, std::numeric_limits<DWORD>::max()));
            if (!WriteFile(file, bytes.data() + total, wanted, &written, nullptr) || written == 0)
                throw std::runtime_error("File write failed or was interrupted");
            total += written;
        }
#else
        const int fd = static_cast<int>(found->second.native);
        std::size_t total = 0;
        while (total < bytes.size())
        {
            const auto position = static_cast<off_t>(offset + total);
            const auto written = ::pwrite(fd, bytes.data() + total, bytes.size() - total, position);
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) throw std::runtime_error("File write failed or was interrupted");
            total += static_cast<std::size_t>(written);
        }
#endif
        return static_cast<std::uint32_t>(bytes.size());
    }

    void ReadOnlyShare::flush_handle(std::uint64_t handle)
    {
        std::lock_guard lock(handles_mutex_);
        const auto found = handles_.find(handle);
        if (found == handles_.end()) throw std::invalid_argument("Unknown or closed session file handle");
        if (!found->second.writable) throw std::runtime_error("File handle does not permit flushing");
#ifdef _WIN32
        if (!FlushFileBuffers(reinterpret_cast<HANDLE>(found->second.native)))
            throw std::runtime_error("Could not flush file data to storage");
#else
        if (::fsync(static_cast<int>(found->second.native)) != 0)
            throw std::runtime_error("Could not flush file data to storage");
#endif
    }

    void ReadOnlyShare::lock_handle(
        std::uint64_t handle, std::uint64_t offset, std::uint64_t length, bool exclusive)
    {
        if (!length || offset > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
            length > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) - offset)
            throw std::out_of_range("Invalid byte-range lock range");
        std::lock_guard lock(handles_mutex_);
        const auto found = handles_.find(handle);
        if (found == handles_.end())
            throw std::invalid_argument("Unknown or closed session file handle");
        if (exclusive && !found->second.writable)
            throw std::runtime_error("Exclusive byte-range locks require a writable handle");
#ifdef _WIN32
        OVERLAPPED range{};
        range.Offset = static_cast<DWORD>(offset & 0xffffffffULL);
        range.OffsetHigh = static_cast<DWORD>(offset >> 32);
        const DWORD low_length = static_cast<DWORD>(length & 0xffffffffULL);
        const DWORD high_length = static_cast<DWORD>(length >> 32);
        const DWORD flags = LOCKFILE_FAIL_IMMEDIATELY |
            (exclusive ? LOCKFILE_EXCLUSIVE_LOCK : 0);
        if (!LockFileEx(reinterpret_cast<HANDLE>(found->second.native), flags, 0,
            low_length, high_length, &range))
            throw std::runtime_error("Byte-range lock is unavailable or failed");
#else
        struct flock request{};
        request.l_type = exclusive ? F_WRLCK : F_RDLCK;
        request.l_whence = SEEK_SET;
        request.l_start = static_cast<off_t>(offset);
        request.l_len = static_cast<off_t>(length);
#ifdef F_OFD_SETLK
        constexpr int lock_command = F_OFD_SETLK;
#else
        constexpr int lock_command = F_SETLK;
#endif
        if (::fcntl(static_cast<int>(found->second.native), lock_command, &request) != 0)
            throw std::runtime_error("Byte-range lock is unavailable or failed (errno " +
                std::to_string(errno) + ")");
#endif
    }

    void ReadOnlyShare::unlock_handle(
        std::uint64_t handle, std::uint64_t offset, std::uint64_t length)
    {
        if (!length || offset > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
            length > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) - offset)
            throw std::out_of_range("Invalid byte-range unlock range");
        std::lock_guard lock(handles_mutex_);
        const auto found = handles_.find(handle);
        if (found == handles_.end())
            throw std::invalid_argument("Unknown or closed session file handle");
#ifdef _WIN32
        OVERLAPPED range{};
        range.Offset = static_cast<DWORD>(offset & 0xffffffffULL);
        range.OffsetHigh = static_cast<DWORD>(offset >> 32);
        const DWORD low_length = static_cast<DWORD>(length & 0xffffffffULL);
        const DWORD high_length = static_cast<DWORD>(length >> 32);
        if (!UnlockFileEx(reinterpret_cast<HANDLE>(found->second.native), 0,
            low_length, high_length, &range))
            throw std::runtime_error("Byte-range unlock failed");
#else
        struct flock request{};
        request.l_type = F_UNLCK;
        request.l_whence = SEEK_SET;
        request.l_start = static_cast<off_t>(offset);
        request.l_len = static_cast<off_t>(length);
#ifdef F_OFD_SETLK
        constexpr int lock_command = F_OFD_SETLK;
#else
        constexpr int lock_command = F_SETLK;
#endif
        if (::fcntl(static_cast<int>(found->second.native), lock_command, &request) != 0)
            throw std::runtime_error("Byte-range unlock failed (errno " +
                std::to_string(errno) + ")");
#endif
    }

    void ReadOnlyShare::create_directory(const std::string& relative_directory)
    {
        const auto relative = parse_relative(relative_directory);
        if (relative.empty()) throw std::invalid_argument("Directory path must not be empty");
#ifdef _WIN32
        const auto parent_path = relative.parent_path();
        UniqueHandle parent = open_relative_handle(
            static_cast<HANDLE>(root_handle_), parent_path, true);
        const std::wstring component = relative.filename().native();
        if (component.empty() || component == L"." || component == L".." || component.size() > 255)
            throw std::invalid_argument("Invalid directory name");
        UNICODE_STRING name{};
        name.Buffer = const_cast<PWSTR>(component.c_str());
        name.Length = static_cast<USHORT>(component.size() * sizeof(wchar_t));
        name.MaximumLength = name.Length;
        OBJECT_ATTRIBUTES attributes{};
        attributes.Length = sizeof(attributes);
        attributes.RootDirectory = parent.get();
        attributes.ObjectName = &name;
        attributes.Attributes = 0x00000040UL | 0x00001000UL;
        IO_STATUS_BLOCK io{};
        HANDLE created = INVALID_HANDLE_VALUE;
        const NTSTATUS status = native_file_api().create_file(
            &created, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &attributes, &io, nullptr, FILE_ATTRIBUTE_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            2 /* FILE_CREATE */,
            0x00000001UL /* FILE_DIRECTORY_FILE */ |
                0x00200000UL /* FILE_OPEN_REPARSE_POINT */ |
                0x00000020UL /* FILE_SYNCHRONOUS_IO_NONALERT */,
            nullptr, 0);
        if (status < 0)
            throw std::runtime_error("Could not create directory beneath the approved share root");
        UniqueHandle directory(created);
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!GetFileInformationByHandleEx(directory.get(), FileAttributeTagInfo, &tag, sizeof(tag)) ||
            !(tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
            throw std::runtime_error("Created directory failed safety validation");
#else
        const int parent = open_relative_descriptor(root_fd_, relative.parent_path(), true);
        const auto name = relative.filename().native();
        if (name.empty() || name == "." || name == "..")
        {
            ::close(parent);
            throw std::invalid_argument("Invalid directory name");
        }
        const int result = ::mkdirat(parent, name.c_str(), 0700);
        const int saved_error = errno;
        ::close(parent);
        if (result != 0)
            throw std::runtime_error("Could not create directory beneath the approved share root (errno " +
                std::to_string(saved_error) + ")");
#endif
    }

    void ReadOnlyShare::rename_path(
        const std::string& source_value, const std::string& destination_value,
        bool replace_existing)
    {
        const auto source = parse_relative(source_value);
        const auto destination = parse_relative(destination_value);
        if (source.empty() || destination.empty())
            throw std::invalid_argument("Rename source and destination must be inside the shared root");
        if (source == destination) return;
#ifdef _WIN32
        UniqueHandle object = open_relative_namespace(static_cast<HANDLE>(root_handle_), source);
        UniqueHandle destination_parent = open_relative_handle(
            static_cast<HANDLE>(root_handle_), destination.parent_path(), true,
            FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_LIST_DIRECTORY | FILE_TRAVERSE);
        const std::wstring target_name = destination.filename().native();
        if (target_name.empty() || target_name == L"." || target_name == L".." || target_name.size() > 255)
            throw std::invalid_argument("Invalid destination name");
        const auto bytes = sizeof(FILE_RENAME_INFO) +
            target_name.size() * sizeof(wchar_t);
        std::vector<std::byte> storage(bytes);
        auto* rename = reinterpret_cast<FILE_RENAME_INFO*>(storage.data());
        rename->ReplaceIfExists = replace_existing ? TRUE : FALSE;
        rename->RootDirectory = destination_parent.get();
        rename->FileNameLength = static_cast<DWORD>(target_name.size() * sizeof(wchar_t));
        std::memcpy(rename->FileName, target_name.data(), rename->FileNameLength);
        IO_STATUS_BLOCK rename_io{};
        constexpr ULONG file_rename_information_class = 10; // NT FileRenameInformation
        const NTSTATUS rename_status = native_file_api().set_information(
            object.get(), &rename_io, rename, static_cast<ULONG>(storage.size()),
            file_rename_information_class);
        if (rename_status < 0)
            throw std::runtime_error("Could not rename/move object inside the approved share (NTSTATUS " +
                std::to_string(static_cast<std::uint32_t>(rename_status)) + ")");
#else
        const int source_parent = open_relative_descriptor(root_fd_, source.parent_path(), true);
        const int destination_parent = open_relative_descriptor(root_fd_, destination.parent_path(), true);
        const auto source_name = source.filename().native();
        const auto destination_name = destination.filename().native();
        struct stat info{};
        if (::fstatat(source_parent, source_name.c_str(), &info, AT_SYMLINK_NOFOLLOW) != 0 ||
            (!S_ISREG(info.st_mode) && !S_ISDIR(info.st_mode))) {
            ::close(source_parent);
            ::close(destination_parent);
            throw std::runtime_error("Rename source is missing or is not a regular file/directory");
        }
        int result = -1;
#if defined(__linux__) && defined(SYS_renameat2)
        result = static_cast<int>(::syscall(SYS_renameat2, source_parent, source_name.c_str(),
            destination_parent, destination_name.c_str(), replace_existing ? 0U : 1U));
#else
        struct stat destination_info{};
        if (!replace_existing &&
            ::fstatat(destination_parent, destination_name.c_str(), &destination_info, AT_SYMLINK_NOFOLLOW) == 0) {
            errno = EEXIST;
        } else {
            result = ::renameat(source_parent, source_name.c_str(), destination_parent, destination_name.c_str());
        }
#endif
        const int saved_error = errno;
        ::close(source_parent);
        ::close(destination_parent);
        if (result != 0)
            throw std::runtime_error("Could not rename/move object inside the approved share (errno " +
                std::to_string(saved_error) + ")");
#endif
    }

    void ReadOnlyShare::remove_path(const std::string& relative_value, bool recursive)
    {
        const auto relative = parse_relative(relative_value);
        if (relative.empty())
            throw std::invalid_argument("The approved share root cannot be removed");
        if (recursive)
            throw std::invalid_argument("Recursive directory removal is not enabled; remove children explicitly first");
#ifdef _WIN32
        UniqueHandle object = open_relative_namespace(static_cast<HANDLE>(root_handle_), relative);
        FILE_DISPOSITION_INFO disposition{};
        disposition.DeleteFile = TRUE;
        if (!SetFileInformationByHandle(object.get(), FileDispositionInfo,
            &disposition, sizeof(disposition)))
            throw std::runtime_error("Could not remove file or empty directory from the approved share");
#else
        const int parent = open_relative_descriptor(root_fd_, relative.parent_path(), true);
        const auto name = relative.filename().native();
        struct stat info{};
        if (::fstatat(parent, name.c_str(), &info, AT_SYMLINK_NOFOLLOW) != 0 ||
            (!S_ISREG(info.st_mode) && !S_ISDIR(info.st_mode))) {
            const int saved_error = errno;
            ::close(parent);
            throw std::runtime_error("Remove target is missing or is not a regular file/directory (errno " +
                std::to_string(saved_error) + ")");
        }
        const int result = ::unlinkat(parent, name.c_str(), S_ISDIR(info.st_mode) ? AT_REMOVEDIR : 0);
        const int saved_error = errno;
        ::close(parent);
        if (result != 0)
            throw std::runtime_error("Could not remove file or empty directory (errno " +
                std::to_string(saved_error) + ")");
#endif
    }

    FileMetadata ReadOnlyShare::stat_path(const std::string& relative_value) const
    {
        const auto relative = parse_relative(relative_value);
#ifdef _WIN32
        UniqueHandle object;
        if (relative.empty()) {
            HANDLE duplicate = INVALID_HANDLE_VALUE;
            if (!DuplicateHandle(GetCurrentProcess(), static_cast<HANDLE>(root_handle_),
                GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS))
                throw std::runtime_error("Could not duplicate approved share root for STAT");
            object = UniqueHandle(duplicate);
        } else {
            object = open_relative_namespace(static_cast<HANDLE>(root_handle_), relative);
        }
        FILE_STANDARD_INFO standard{};
        FILE_BASIC_INFO basic{};
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!GetFileInformationByHandleEx(object.get(), FileStandardInfo, &standard, sizeof(standard)) ||
            !GetFileInformationByHandleEx(object.get(), FileBasicInfo, &basic, sizeof(basic)) ||
            !GetFileInformationByHandleEx(object.get(), FileAttributeTagInfo, &tag, sizeof(tag)))
            throw std::runtime_error("Could not obtain filesystem metadata");
        constexpr std::int64_t windows_to_unix_epoch_ticks = 116444736000000000LL;
        FileMetadata result;
        result.is_directory = standard.Directory != FALSE;
        result.size = result.is_directory || standard.EndOfFile.QuadPart < 0
            ? 0 : static_cast<std::uint64_t>(standard.EndOfFile.QuadPart);
        result.modified_unix_ns =
            (basic.LastWriteTime.QuadPart - windows_to_unix_epoch_ticks) * 100;
        result.attributes = tag.FileAttributes;
        return result;
#else
        struct stat info{};
        if (relative.empty()) {
            if (::fstat(root_fd_, &info) != 0)
                throw std::runtime_error("Could not obtain approved share root metadata");
        } else {
            const int parent = open_relative_descriptor(root_fd_, relative.parent_path(), true);
            const auto name = relative.filename().native();
            const int result = ::fstatat(parent, name.c_str(), &info, AT_SYMLINK_NOFOLLOW);
            const int saved_error = errno;
            ::close(parent);
            if (result != 0)
                throw std::runtime_error("Could not obtain metadata for requested share path (errno " +
                    std::to_string(saved_error) + ")");
        }
        if (!S_ISREG(info.st_mode) && !S_ISDIR(info.st_mode))
            throw std::runtime_error("STAT target is not a regular file or directory");
        FileMetadata result;
        result.is_directory = S_ISDIR(info.st_mode);
        result.size = result.is_directory || info.st_size < 0
            ? 0 : static_cast<std::uint64_t>(info.st_size);
#if defined(__APPLE__)
        result.modified_unix_ns = static_cast<std::int64_t>(info.st_mtimespec.tv_sec) * 1000000000LL +
            info.st_mtimespec.tv_nsec;
#else
        result.modified_unix_ns = static_cast<std::int64_t>(info.st_mtim.tv_sec) * 1000000000LL +
            info.st_mtim.tv_nsec;
#endif
        result.attributes = static_cast<std::uint32_t>(info.st_mode & 07777);
        return result;
#endif
    }

    std::vector<std::uint8_t> ReadOnlyShare::read_handle(
        std::uint64_t handle, std::uint64_t offset, std::uint32_t length) const
    {
        if (length > max_read_size)
            throw std::length_error("READ request exceeds the 4 MiB limit");
        std::lock_guard lock(handles_mutex_);
        const auto found = handles_.find(handle);
        if (found == handles_.end())
            throw std::invalid_argument("Unknown or closed session file handle");
        if (!found->second.readable)
            throw std::runtime_error("File handle does not permit reading");
#ifdef _WIN32
        HANDLE file = reinterpret_cast<HANDLE>(found->second.native);
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(file, &size) || size.QuadPart < 0)
            throw std::runtime_error("Could not obtain opened file size");
        const auto file_size = static_cast<std::uint64_t>(size.QuadPart);
        if (offset > file_size || length > file_size - offset ||
            offset > static_cast<std::uint64_t>(std::numeric_limits<LONGLONG>::max()))
            throw std::out_of_range("READ range is outside the opened file");
        LARGE_INTEGER position{};
        position.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(file, position, nullptr, FILE_BEGIN))
            throw std::runtime_error("Could not seek opened file handle");
        std::vector<std::uint8_t> bytes(length);
        std::size_t total = 0;
        while (total < bytes.size())
        {
            DWORD received = 0;
            const DWORD wanted = static_cast<DWORD>(std::min<std::size_t>(
                bytes.size() - total, std::numeric_limits<DWORD>::max()));
            if (!ReadFile(file, bytes.data() + total, wanted, &received, nullptr) || received == 0)
                throw std::runtime_error("Opened file changed or read was interrupted");
            total += received;
        }
        return bytes;
#else
        const int fd = static_cast<int>(found->second.native);
        struct stat info{};
        if (::fstat(fd, &info) != 0 || info.st_size < 0)
            throw std::runtime_error("Could not inspect opened file handle");
        const auto file_size = static_cast<std::uint64_t>(info.st_size);
        if (offset > file_size || length > file_size - offset ||
            offset > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max()))
            throw std::out_of_range("READ range is outside the opened file");
        std::vector<std::uint8_t> bytes(length);
        std::size_t total = 0;
        while (total < bytes.size())
        {
            const auto position = static_cast<off_t>(offset + total);
            const auto received = ::pread(fd, bytes.data() + total, bytes.size() - total, position);
            if (received < 0 && errno == EINTR) continue;
            if (received <= 0) throw std::runtime_error("Opened file read was interrupted");
            total += static_cast<std::size_t>(received);
        }
        return bytes;
#endif
    }

    void ReadOnlyShare::close_handle(std::uint64_t handle)
    {
        std::lock_guard lock(handles_mutex_);
        const auto found = handles_.find(handle);
        if (found == handles_.end())
            throw std::invalid_argument("Unknown or already closed session file handle");
#ifdef _WIN32
        CloseHandle(reinterpret_cast<HANDLE>(found->second.native));
#else
        ::close(static_cast<int>(found->second.native));
#endif
        handles_.erase(found);
    }

    const std::filesystem::path& ReadOnlyShare::root() const noexcept
    {
        return root_;
    }
}
