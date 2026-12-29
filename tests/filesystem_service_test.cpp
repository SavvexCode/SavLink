#include "savlink/filesystem_service.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <thread>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace
{
    void require(bool condition, const char* message)
    {
        if (!condition) throw std::runtime_error(message);
    }
}

int main()
{
    try
    {
        const auto base = std::filesystem::current_path() / "filesystem-test-data";
#ifdef _WIN32
        const std::string stale_link_cleanup = "cmd.exe /c rmdir \"" +
            (base / "share" / "escape-link").string() + "\" >NUL 2>&1";
        (void)std::system(stale_link_cleanup.c_str());
#endif
        std::filesystem::remove_all(base);
        std::filesystem::create_directories(base / "share" / "docs");
        {
            std::ofstream file(base / "share" / "hello.txt", std::ios::binary);
            file << "SavLink remote storage test";
        }
        {
            std::ofstream file(base / "share" / "docs" / "nested.txt", std::ios::binary);
            file << "nested";
        }
        {
            std::vector<std::uint8_t> large_data(4U * 1024U * 1024U);
            for (std::size_t i = 0; i < large_data.size(); ++i)
                large_data[i] = static_cast<std::uint8_t>(i % 251U);
            std::ofstream file(base / "share" / "large-read.bin", std::ios::binary);
            file.write(reinterpret_cast<const char*>(large_data.data()),
                static_cast<std::streamsize>(large_data.size()));
        }

        savlink::filesystem::ReadOnlyShare share(base / "share");
        const auto root_entries = share.list("");
        require(root_entries.size() == 3, "root listing should return three entries");
        require(root_entries[0].name == "docs" && root_entries[0].is_directory,
                "directory metadata should be correct");
        require(root_entries[1].name == "hello.txt" && root_entries[1].size == 27,
                "file metadata should be correct");

        const auto nested = share.list("docs");
        require(nested.size() == 1 && nested[0].name == "nested.txt",
                "nested directory listing should work");

        const auto file_metadata = share.stat_path("hello.txt");
        require(!file_metadata.is_directory && file_metadata.size == 27 &&
            file_metadata.modified_unix_ns != 0,
            "STAT should return file type, size and modification time");
        const auto directory_metadata = share.stat_path("docs");
        require(directory_metadata.is_directory && directory_metadata.size == 0,
            "STAT should identify directories and report zero content size");

        const auto bytes = share.read("hello.txt", 8, 6);
        require(std::string(bytes.begin(), bytes.end()) == "remote",
                "bounded offset read should return requested bytes");

        const auto file_handle = share.open_read("hello.txt");
        const auto handle_bytes = share.read_handle(file_handle, 8, 6);
        require(std::string(handle_bytes.begin(), handle_bytes.end()) == "remote",
                "session handle read should return requested bytes");
        share.close_handle(file_handle);

        const auto large_handle = share.open_read("large-read.bin");
        const auto large_bytes = share.read_handle(large_handle, 0, 4U * 1024U * 1024U);
        require(large_bytes.size() == 4U * 1024U * 1024U &&
            large_bytes.front() == 0 && large_bytes.back() == static_cast<std::uint8_t>((large_bytes.size() - 1) % 251U),
            "host must serve a complete 4 MiB READ request");
        share.close_handle(large_handle);

        bool closed_handle_rejected = false;
        try { (void)share.read_handle(file_handle, 0, 1); }
        catch (const std::exception&) { closed_handle_rejected = true; }
        require(closed_handle_rejected, "closed session handles must be rejected");

        const auto write_handle = share.open_write("created-by-savlink.txt", 1);
        const std::string write_text = "SavLink write path works";
        const std::vector<std::uint8_t> write_bytes(write_text.begin(), write_text.end());
        require(share.write_handle(write_handle, 0, write_bytes) == write_bytes.size(),
                "WRITE should report the number of bytes written");
        share.flush_handle(write_handle);
        share.close_handle(write_handle);
        const auto written_back = share.read("created-by-savlink.txt", 0,
            static_cast<std::uint32_t>(write_text.size()));
        require(std::string(written_back.begin(), written_back.end()) == write_text,
                "created file should contain written bytes");

        const auto exclusive_lock_handle = share.open_write("created-by-savlink.txt", 0);
        share.lock_handle(exclusive_lock_handle, 0, 16, true);
        share.unlock_handle(exclusive_lock_handle, 0, 16);
        share.close_handle(exclusive_lock_handle);
        const auto shared_lock_handle = share.open_read("hello.txt");
        share.lock_handle(shared_lock_handle, 0, 8, false);
        share.unlock_handle(shared_lock_handle, 0, 8);
        share.close_handle(shared_lock_handle);
        bool zero_length_lock_rejected = false;
        try { share.lock_handle(write_handle, 0, 0, true); }
        catch (const std::exception&) { zero_length_lock_rejected = true; }
        require(zero_length_lock_rejected, "zero-length byte-range locks must be rejected");

        share.create_directory("created-dir");
        const auto created_entries = share.list("");
        require(std::any_of(created_entries.begin(), created_entries.end(),
            [](const auto& entry) { return entry.name == "created-dir" && entry.is_directory; }),
            "owner-approved directory creation should create a visible directory");
        bool duplicate_directory_rejected = false;
        try { share.create_directory("created-dir"); }
        catch (const std::exception&) { duplicate_directory_rejected = true; }
        require(duplicate_directory_rejected, "directory creation must not silently overwrite existing entries");
        bool traversal_mkdir_rejected = false;
        try { share.create_directory("../outside-dir"); }
        catch (const std::exception&) { traversal_mkdir_rejected = true; }
        require(traversal_mkdir_rejected, "directory creation must reject parent traversal");

        share.rename_path("created-by-savlink.txt", "renamed-by-savlink.txt", false);
        const auto renamed_bytes = share.read("renamed-by-savlink.txt", 0,
            static_cast<std::uint32_t>(write_text.size()));
        require(std::string(renamed_bytes.begin(), renamed_bytes.end()) == write_text,
                "renamed file must retain its contents");
        bool traversal_rename_rejected = false;
        try { share.rename_path("renamed-by-savlink.txt", "../outside.txt", false); }
        catch (const std::exception&) { traversal_rename_rejected = true; }
        require(traversal_rename_rejected, "rename must reject destinations outside the share");
        share.remove_path("renamed-by-savlink.txt");
        bool removed_file_missing = false;
        try { (void)share.read("renamed-by-savlink.txt", 0, 1); }
        catch (const std::exception&) { removed_file_missing = true; }
        require(removed_file_missing, "REMOVE must delete the selected file");
        share.rename_path("created-dir", "moved-dir", false);
        const auto moved_directory_entries = share.list("moved-dir");
        require(moved_directory_entries.empty(), "directory MOVE must preserve the empty directory");
        bool old_directory_missing = false;
        try { (void)share.list("created-dir"); }
        catch (const std::exception&) { old_directory_missing = true; }
        require(old_directory_missing, "directory MOVE must remove the old name");
        share.remove_path("moved-dir");
        bool removed_directory_missing = false;
        try { (void)share.list("moved-dir"); }
        catch (const std::exception&) { removed_directory_missing = true; }
        require(removed_directory_missing, "REMOVE must delete an empty directory");
        bool recursive_remove_rejected = false;
        try { share.remove_path("docs", true); }
        catch (const std::exception&) { recursive_remove_rejected = true; }
        require(recursive_remove_rejected, "recursive deletion must be rejected until safe traversal is implemented");

        const auto denied_write_handle = share.open_read("hello.txt");
        bool read_handle_write_rejected = false;
        try { (void)share.write_handle(denied_write_handle, 0, write_bytes); }
        catch (const std::exception&) { read_handle_write_rejected = true; }
        require(read_handle_write_rejected, "read-only handles must reject WRITE");
        share.close_handle(denied_write_handle);

        bool double_close_rejected = false;
        try { share.close_handle(file_handle); }
        catch (const std::exception&) { double_close_rejected = true; }
        require(double_close_rejected, "double close must be rejected");

        std::vector<std::uint64_t> bounded_handles;
        for (int i = 0; i < 128; ++i)
            bounded_handles.push_back(share.open_read("hello.txt"));
        bool handle_limit_enforced = false;
        try { (void)share.open_read("hello.txt"); }
        catch (const std::exception&) { handle_limit_enforced = true; }
        require(handle_limit_enforced, "session handle table must enforce its 128-handle cap");
        for (const auto id : bounded_handles) share.close_handle(id);

        bool traversal_rejected = false;
        try { (void)share.list("../"); }
        catch (const std::exception&) { traversal_rejected = true; }
        require(traversal_rejected, "parent traversal must be rejected");

        bool dot_rejected = false;
        try { (void)share.list("."); }
        catch (const std::exception&) { dot_rejected = true; }
        require(dot_rejected, "explicit current-directory components must be rejected");

        bool nul_rejected = false;
        try { (void)share.list(std::string("docs\0hidden", 10)); }
        catch (const std::exception&) { nul_rejected = true; }
        require(nul_rejected, "embedded NUL bytes must be rejected");

        std::filesystem::create_directories(base / "outside");
        {
            std::ofstream outside(base / "outside" / "secret.txt", std::ios::binary);
            outside << "must never be exposed";
        }
        std::error_code symlink_error;
        const auto escape_link = base / "share" / "escape-link";
        std::filesystem::create_directory_symlink(base / "outside", escape_link, symlink_error);
        bool link_created = !symlink_error;
#ifdef _WIN32
        if (!link_created)
        {
            const std::string command = "cmd.exe /c mklink /J \"" + escape_link.string() +
                "\" \"" + (base / "outside").string() + "\" >NUL";
            link_created = std::system(command.c_str()) == 0;
        }
#endif
        if (link_created)
        {
            const auto after_link = share.list("");
            const bool link_visible = std::any_of(after_link.begin(), after_link.end(),
                [](const auto& entry) { return entry.name == "escape-link"; });
            require(!link_visible, "directory reparse links must not appear in listings");
            bool link_read_rejected = false;
            try { (void)share.list("escape-link"); }
            catch (const std::exception&) { link_read_rejected = true; }
            require(link_read_rejected, "directory reparse links must not be traversable");
            bool outside_file_rejected = false;
            try { (void)share.read("escape-link/secret.txt", 0, 1); }
            catch (const std::exception&) { outside_file_rejected = true; }
            require(outside_file_rejected, "files beneath an external reparse point must not be readable");
            std::cout << "Directory reparse-point rejection: PASS\n";
        }
        else
        {
            std::cout << "Directory reparse-point test: SKIPPED (link creation not permitted)\n";
        }

#ifdef _WIN32
        // Race a real directory against a junction pointing outside the share.
        // Every successful read must come from the in-root file; failures caused
        // by the short rename windows are acceptable.
        const auto pivot = base / "share" / "pivot";
        const auto pivot_real = base / "share" / "pivot-real";
        const auto pivot_link = base / "share" / "pivot-link";
        std::filesystem::create_directories(pivot);
        {
            std::ofstream inside(pivot / "secret.txt", std::ios::binary);
            inside << "inside";
        }
        const std::string pivot_junction = "cmd.exe /c mklink /J \"" + pivot_link.string() +
            "\" \"" + (base / "outside").string() + "\" >NUL";
        const bool pivot_link_created = std::system(pivot_junction.c_str()) == 0;
        if (pivot_link_created)
        {
            std::atomic<bool> stop{false};
            std::atomic<bool> escaped{false};
            std::thread attacker([&] {
                while (!stop.load())
                {
                    std::error_code ec;
                    std::filesystem::rename(pivot, pivot_real, ec);
                    if (!ec)
                    {
                        std::filesystem::rename(pivot_link, pivot, ec);
                        if (!ec)
                            std::filesystem::rename(pivot, pivot_link, ec);
                        std::filesystem::rename(pivot_real, pivot, ec);
                    }
                    else
                    {
                        std::this_thread::yield();
                    }
                }
            });
            for (int i = 0; i < 1500; ++i)
            {
                try
                {
                    const auto result = share.read("pivot/secret.txt", 0, 64);
                    if (std::string(result.begin(), result.end()) != "inside")
                        escaped.store(true);
                }
                catch (const std::exception&)
                {
                    // Path may be temporarily absent or resolve to a rejected junction.
                }
            }
            stop.store(true);
            attacker.join();
            require(!escaped.load(), "concurrent directory/junction swap escaped the share root");
            std::cout << "Concurrent rename/junction escape stress: PASS\n";
            const std::string pivot_cleanup = "cmd.exe /c rmdir \"" + pivot_link.string() + "\" >NUL 2>&1";
            (void)std::system(pivot_cleanup.c_str());
            std::filesystem::remove_all(pivot);
            std::filesystem::remove_all(pivot_real);
        }
        else
        {
            std::cout << "Concurrent rename/junction stress: SKIPPED (junction creation not permitted)\n";
            std::filesystem::remove_all(pivot);
        }
#endif

        bool absolute_rejected = false;
        try { (void)share.read((base / "share" / "hello.txt").string(), 0, 1); }
        catch (const std::exception&) { absolute_rejected = true; }
        require(absolute_rejected, "absolute paths must be rejected");

        bool range_rejected = false;
        try { (void)share.read("hello.txt", 1000, 1); }
        catch (const std::exception&) { range_rejected = true; }
        require(range_rejected, "out-of-range reads must be rejected");

        bool size_rejected = false;
        try { (void)share.read("hello.txt", 0, 1024U * 1024U + 1U); }
        catch (const std::exception&) { size_rejected = true; }
        require(size_rejected, "oversized reads must be rejected");

#ifdef _WIN32
        const std::string link_cleanup = "cmd.exe /c rmdir \"" + escape_link.string() + "\" >NUL 2>&1";
        (void)std::system(link_cleanup.c_str());
#else
        std::error_code cleanup_error;
        std::filesystem::remove(escape_link, cleanup_error);
#endif
        std::filesystem::remove_all(base);
        std::cout << "Directory listing: PASS\n";
        std::cout << "Nested listing: PASS\n";
        std::cout << "Bounded offset read: PASS\n";
        std::cout << "Path traversal rejection: PASS\n";
        std::cout << "Absolute path rejection: PASS\n";
        std::cout << "Read range and size limits: PASS\n";
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << "Filesystem service test failed: " << error.what() << '\n';
        return 1;
    }
}
