cmake_minimum_required(VERSION 3.20)

project(SavLink
    VERSION 0.1.0
    DESCRIPTION "Simple, lightweight peer-to-peer storage access"
    LANGUAGES CXX
)

if(WIN32)
    set(SAVLINK_PLATFORM_SOURCE
        platform/windows/network_interfaces.cpp
        platform/windows/winfsp_remote.cpp
    )
    set(SAVLINK_SECURE_SOURCE src/secure_transport.cpp)
elseif(UNIX)
    set(SAVLINK_PLATFORM_SOURCE platform/linux/network_interfaces.cpp)
    set(SAVLINK_SECURE_SOURCE platform/linux/secure_transport.cpp)
else()
    message(FATAL_ERROR "SavLink currently supports Windows and Linux only.")
endif()

add_executable(savlink-node
    apps/node/main.cpp
    src/network_discovery.cpp
    src/device_identity.cpp
    src/device_signing.cpp
    src/pairing_transport.cpp
    src/trusted_peers.cpp
    src/protocol.cpp
    src/filesystem_protocol.cpp
    src/filesystem_service.cpp
    src/session_auth.cpp
    ${SAVLINK_SECURE_SOURCE}
    src/tcp_transport.cpp
    ${SAVLINK_PLATFORM_SOURCE}
)

target_include_directories(savlink-node PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_features(savlink-node PRIVATE cxx_std_20)

if(WIN32)
    add_custom_target(savlink-ethernet-fallback-helper ALL
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/SavLink-EthernetFallback.ps1"
            "${CMAKE_CURRENT_BINARY_DIR}/SavLink-EthernetFallback.ps1"
        DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/SavLink-EthernetFallback.ps1"
        VERBATIM
    )
    add_dependencies(savlink-node savlink-ethernet-fallback-helper)
    find_path(WINFSP_INCLUDE_DIR
        NAMES winfsp/winfsp.h
        PATHS
            "C:/Program Files (x86)/WinFsp/inc"
        REQUIRED
    )
    find_library(WINFSP_LIBRARY
        NAMES winfsp-x64
        PATHS
            "C:/Program Files (x86)/WinFsp/lib"
        REQUIRED
    )
    find_file(WINFSP_RUNTIME_DLL
        NAMES winfsp-x64.dll
        PATHS
            "C:/Program Files (x86)/WinFsp/bin"
        REQUIRED
    )
    target_include_directories(savlink-node SYSTEM PRIVATE "${WINFSP_INCLUDE_DIR}")
    target_link_libraries(savlink-node PRIVATE
        iphlpapi ws2_32 bcrypt crypt32 secur32 ncrypt shell32 "${WINFSP_LIBRARY}"
    )
    add_custom_command(TARGET savlink-node POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${WINFSP_RUNTIME_DLL}" "$<TARGET_FILE_DIR:savlink-node>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/SavLink-EthernetFallback.ps1"
            "$<TARGET_FILE_DIR:savlink-node>/SavLink-EthernetFallback.ps1"
        VERBATIM
    )

    # Small native control-plane app; the existing node remains the filesystem worker.
    add_executable(savlink-windows WIN32
        apps/windows/main.cpp
        src/trusted_peers.cpp
    )
    target_include_directories(savlink-windows PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_features(savlink-windows PRIVATE cxx_std_20)
    target_link_libraries(savlink-windows PRIVATE user32)
    add_dependencies(savlink-windows savlink-node)
elseif(UNIX)
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto SSL)
    target_link_libraries(savlink-node PRIVATE OpenSSL::Crypto OpenSSL::SSL)
endif()

if(MSVC)
    target_compile_options(savlink-node PRIVATE /W4 /permissive-)
else()
    target_compile_options(savlink-node PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(trusted-peers-test
    tests/trusted_peers_test.cpp
    src/trusted_peers.cpp
)
target_include_directories(trusted-peers-test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_features(trusted-peers-test PRIVATE cxx_std_20)

if(MSVC)
    target_compile_options(trusted-peers-test PRIVATE /W4 /permissive-)
else()
    target_compile_options(trusted-peers-test PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(protocol-test
    tests/protocol_test.cpp
    src/protocol.cpp
)
target_include_directories(protocol-test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_features(protocol-test PRIVATE cxx_std_20)

if(MSVC)
    target_compile_options(protocol-test PRIVATE /W4 /permissive-)
else()
    target_compile_options(protocol-test PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(filesystem-service-test
    tests/filesystem_service_test.cpp
    src/filesystem_service.cpp
)

add_executable(filesystem-protocol-test
    tests/filesystem_protocol_test.cpp
    src/filesystem_protocol.cpp
)
target_include_directories(filesystem-protocol-test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_features(filesystem-protocol-test PRIVATE cxx_std_20)
if(MSVC)
    target_compile_options(filesystem-protocol-test PRIVATE /W4 /permissive-)
else()
    target_compile_options(filesystem-protocol-test PRIVATE -Wall -Wextra -Wpedantic)
endif()
target_include_directories(filesystem-service-test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_features(filesystem-service-test PRIVATE cxx_std_20)
if(MSVC)
    target_compile_options(filesystem-service-test PRIVATE /W4 /permissive-)
else()
    target_compile_options(filesystem-service-test PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(session-auth-test
    tests/session_auth_test.cpp
    src/session_auth.cpp
)
target_include_directories(session-auth-test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_features(session-auth-test PRIVATE cxx_std_20)
if(MSVC)
    target_compile_options(session-auth-test PRIVATE /W4 /permissive-)
else()
    target_compile_options(session-auth-test PRIVATE -Wall -Wextra -Wpedantic)
endif()

file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/trusted-peers-test-data")

enable_testing()
add_test(NAME savlink_version COMMAND savlink-node --version)
add_test(NAME savlink_interface_inspection COMMAND savlink-node --interfaces)
if(WIN32)
    add_test(NAME savlink_ethernet_diagnostics COMMAND savlink-node --ethernet-diagnose)
endif()
add_test(NAME trusted_peers_registry COMMAND trusted-peers-test)
add_test(NAME protocol_frame_codec COMMAND protocol-test)
add_test(NAME filesystem_payload_schemas COMMAND filesystem-protocol-test)
add_test(NAME session_auth_transcript COMMAND session-auth-test)
add_test(NAME filesystem_share_engine COMMAND filesystem-service-test)
set_tests_properties(trusted_peers_registry PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/trusted-peers-test-data"
)

if(WIN32)
    find_program(SAVLINK_POWERSHELL_EXECUTABLE NAMES powershell.exe)
    if(SAVLINK_POWERSHELL_EXECUTABLE)
        add_test(NAME authenticated_filesystem_loopback
            COMMAND ${SAVLINK_POWERSHELL_EXECUTABLE} -NoProfile -ExecutionPolicy Bypass
                -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/windows_share_e2e.ps1
                -ExePath $<TARGET_FILE:savlink-node>
        )
        set_tests_properties(authenticated_filesystem_loopback PROPERTIES TIMEOUT 60)
        add_test(NAME authenticated_lan_discovery
            COMMAND ${SAVLINK_POWERSHELL_EXECUTABLE} -NoProfile -ExecutionPolicy Bypass
                -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/windows_lan_discovery_e2e.ps1
                -ExePath $<TARGET_FILE:savlink-node>
        )
        set_tests_properties(authenticated_lan_discovery PROPERTIES TIMEOUT 90)
        add_test(NAME winfsp_readonly_mount
            COMMAND ${SAVLINK_POWERSHELL_EXECUTABLE} -NoProfile -ExecutionPolicy Bypass
                -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/winfsp_readonly_mount_test.ps1
                -ExePath $<TARGET_FILE:savlink-node>
        )
        set_tests_properties(winfsp_readonly_mount PROPERTIES TIMEOUT 90)
        add_test(NAME ethernet_fallback_safety
            COMMAND ${SAVLINK_POWERSHELL_EXECUTABLE} -NoProfile -ExecutionPolicy Bypass
                -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/windows_ethernet_fallback_safety_test.ps1
                -HelperPath ${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/SavLink-EthernetFallback.ps1
        )
        set_tests_properties(ethernet_fallback_safety PROPERTIES TIMEOUT 30)
        add_test(NAME windows_identity_state_directory
            COMMAND ${SAVLINK_POWERSHELL_EXECUTABLE} -NoProfile -ExecutionPolicy Bypass
                -File ${CMAKE_CURRENT_SOURCE_DIR}/tests/windows_identity_state_directory_test.ps1
                -ExePath $<TARGET_FILE:savlink-node>
        )
        set_tests_properties(windows_identity_state_directory PROPERTIES TIMEOUT 30)
    endif()
endif()


# Optional Qt 6 desktop application. Kept separate from the proven Win32 manager
# so the existing executable and its mount behavior remain available as fallback.
option(SAVLINK_BUILD_QT_DESKTOP "Build the Qt 6 SavLink desktop dashboard" OFF)
if(WIN32 AND SAVLINK_BUILD_QT_DESKTOP)
    enable_language(RC)
    find_package(Qt6 6.8 REQUIRED COMPONENTS Widgets)

    add_executable(savlink-desktop WIN32
        apps/windows/qt_main.cpp
        src/trusted_peers.cpp
        src/device_identity.cpp
        platform/windows/network_interfaces.cpp
        apps/windows/assets/savlink.rc
    )
    target_include_directories(savlink-desktop PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_compile_features(savlink-desktop PRIVATE cxx_std_20)
    target_link_libraries(savlink-desktop PRIVATE Qt6::Widgets user32 iphlpapi ws2_32 shell32 bcrypt crypt32)
    add_dependencies(savlink-desktop savlink-node)

    add_custom_command(TARGET savlink-desktop POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:savlink-node>" "$<TARGET_FILE_DIR:savlink-desktop>"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${WINFSP_RUNTIME_DLL}" "$<TARGET_FILE_DIR:savlink-desktop>"
        COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:savlink-desktop>/assets"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_CURRENT_SOURCE_DIR}/apps/windows/assets/savlink.svg"
            "$<TARGET_FILE_DIR:savlink-desktop>/assets/savlink.svg"
        VERBATIM
    )

    get_filename_component(SAVLINK_QT_PREFIX "${Qt6_DIR}/../../.." ABSOLUTE)
    find_program(SAVLINK_WINDEPLOYQT NAMES windeployqt.exe
        HINTS "${SAVLINK_QT_PREFIX}/bin"
    )
    if(SAVLINK_WINDEPLOYQT)
        add_custom_command(TARGET savlink-desktop POST_BUILD
            COMMAND "${SAVLINK_WINDEPLOYQT}" --release --no-translations --compiler-runtime
                "$<TARGET_FILE:savlink-desktop>"
            VERBATIM
        )
    endif()
endif()
