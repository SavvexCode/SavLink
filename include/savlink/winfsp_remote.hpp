#pragma once

#include <cstdint>
#include <string>

namespace savlink::winfsp
{
    void run_remote_mount(const char* host, std::uint16_t port,
                          const std::wstring& mount_point, bool writable = false,
                          const std::wstring& stop_event_name = {});
}
