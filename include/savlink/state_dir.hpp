#pragma once

#include <cstdlib>
#include <filesystem>

namespace savlink
{
    inline std::filesystem::path state_directory()
    {
#ifdef _WIN32
        if (const wchar_t* home = _wgetenv(L"SAVLINK_HOME")) return home;
#else
        if (const char* home = std::getenv("SAVLINK_HOME")) return home;
#endif
        return ".savlink";
    }
}
