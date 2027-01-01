#include "savlink/secure_transport.hpp"

#include "savlink/device_identity.hpp"
#include "savlink/device_signing.hpp"
#include "savlink/session_auth.hpp"
#include "savlink/trusted_peers.hpp"
#include "savlink/filesystem_service.hpp"
#include "savlink/filesystem_protocol.hpp"
#include "savlink/protocol.hpp"
#include "savlink/network_discovery.hpp"

#ifndef _WIN32
#error "The Schannel secure transport is currently implemented for Windows only."
#endif

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <ncrypt.h>
#define SECURITY_WIN32
#include <winternl.h>
#define SCHANNEL_USE_BLACKLISTS
#include <security.h>
#include <schannel.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>


namespace
{
    using Socket = SOCKET;
    constexpr Socket invalid_socket = INVALID_SOCKET;
    constexpr ULONG stream_flags = ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY |
        ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT | ISC_REQ_ALLOCATE_MEMORY;
    constexpr ULONG accept_flags = ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY |
        ASC_REQ_REPLAY_DETECT | ASC_REQ_SEQUENCE_DETECT | ASC_REQ_ALLOCATE_MEMORY;
    // Bound stalled peer I/O so filesystem callbacks cannot pin Explorer for minutes.
    // This is a per-socket-operation timeout; healthy streaming continues across successive reads.
    constexpr DWORD io_timeout_ms = 20000;
    constexpr std::string_view exporter_label = "EXPERIMENTAL-SAVLINK-SESSION-AUTH-v1";

    // Small, best-effort diagnostic log for installed two-PC testing. It records
    // transport state only; never credentials, private keys, or file contents.
    void diagnostic_log(const std::string& message) noexcept
    {
        static std::mutex log_mutex;
        try
        {
            std::lock_guard lock(log_mutex);
            HANDLE cross_process_mutex = CreateMutexW(nullptr, FALSE, L"Local\\SavLink.ConnectionLog.Lock");
            if (cross_process_mutex)
            {
                const DWORD wait_result = WaitForSingleObject(cross_process_mutex, INFINITE);
                if (wait_result != WAIT_OBJECT_0 && wait_result != WAIT_ABANDONED)
                {
                    CloseHandle(cross_process_mutex);
                    cross_process_mutex = nullptr;
                }
            }
            struct CrossProcessLogLock
            {
                HANDLE value;
                ~CrossProcessLogLock() { if (value) { ReleaseMutex(value); CloseHandle(value); } }
            } cross_process_lock{cross_process_mutex};
            std::filesystem::path log_directory;
            if (const wchar_t* home = _wgetenv(L"SAVLINK_HOME"))
                log_directory = std::filesystem::path(home).parent_path() / L"Logs";
            else if (const wchar_t* local = _wgetenv(L"LOCALAPPDATA"))
                log_directory = std::filesystem::path(local) / L"SavLink" / L"Logs";
            else
                log_directory = std::filesystem::current_path() / L".savlink" / L"Logs";

            std::filesystem::create_directories(log_directory);
            const auto log_path = log_directory / L"connection.log";
            std::error_code size_error;
            if (std::filesystem::file_size(log_path, size_error) > 5U * 1024U * 1024U && !size_error)
            {
                const auto previous = log_directory / L"connection.log.1";
                std::error_code ignored;
                std::filesystem::remove(previous, ignored);
                std::filesystem::rename(log_path, previous, ignored);
            }

            SYSTEMTIME now{};
            GetLocalTime(&now);
            char timestamp[40]{};
            std::snprintf(timestamp, sizeof(timestamp),
                "%04u-%02u-%02u %02u:%02u:%02u.%03u",
                now.wYear, now.wMonth, now.wDay, now.wHour,
                now.wMinute, now.wSecond, now.wMilliseconds);
            std::ofstream output(log_path, std::ios::binary | std::ios::app);
            if (output)
                output << timestamp << " [pid=" << GetCurrentProcessId() << "] "
                       << message << "\r\n";
        }
        catch (...) { /* Diagnostics must never interrupt networking. */ }
    }

    void check_status(SECURITY_STATUS status, const char* what)
    {
        if (status != SEC_E_OK)
            throw std::runtime_error(std::string(what) + " failed (SSPI 0x" +
                [] (unsigned long v) { char b[16]{}; std::snprintf(b, sizeof(b), "%08lx", v); return std::string(b); }(static_cast<unsigned long>(status)) + ")");
    }

    class Winsock
    {
    public:
        Winsock() { WSADATA d{}; const int r = WSAStartup(MAKEWORD(2,2), &d); if (r) throw std::runtime_error("WSAStartup failed"); }
        ~Winsock() { WSACleanup(); }
    };

    class SocketHandle
    {
    public:
        SocketHandle() = default;
        explicit SocketHandle(Socket s) : s_(s) { if (s_ == invalid_socket) throw std::runtime_error("Socket creation failed"); }
        ~SocketHandle() { if (s_ != invalid_socket) closesocket(s_); }
        SocketHandle(const SocketHandle&) = delete;
        SocketHandle& operator=(const SocketHandle&) = delete;
        SocketHandle(SocketHandle&& o) noexcept : s_(o.s_) { o.s_ = invalid_socket; }
        SocketHandle& operator=(SocketHandle&& o) noexcept { if (this != &o) { if (s_ != invalid_socket) closesocket(s_); s_=o.s_; o.s_=invalid_socket; } return *this; }
        Socket get() const { return s_; }
    private: Socket s_{invalid_socket};
    };

    void set_timeouts(Socket s)
    {
        DWORD timeout = io_timeout_ms;
        if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) != 0 ||
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) != 0)
            throw std::runtime_error("Could not set socket timeouts");
        BOOL enable = TRUE;
        (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&enable), sizeof(enable));
        (void)setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&enable), sizeof(enable));
    }

    void send_all(Socket s, const void* data, std::size_t size)
    {
        auto p = static_cast<const char*>(data);
        while (size) {
            const int n = send(s, p, static_cast<int>(std::min<std::size_t>(size, 1u << 20)), 0);
            if (n <= 0) {
                const int socket_error = WSAGetLastError();
                throw std::runtime_error("Socket send failed; result=" + std::to_string(n) +
                    "; WSAGetLastError=" + std::to_string(socket_error));
            }
            p += n; size -= static_cast<std::size_t>(n);
        }
    }

    class EphemeralCertificate
    {
    public:
        EphemeralCertificate()
        {
            if (NCryptOpenStorageProvider(&provider_, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS)
                throw std::runtime_error("Could not open Windows CNG key storage provider");
            static std::atomic<std::uint64_t> certificate_sequence{0};
            const auto sequence = certificate_sequence.fetch_add(1, std::memory_order_relaxed);
            container_ = L"SavLinkEphemeral_" + std::to_wstring(GetCurrentProcessId()) +
                L"_" + std::to_wstring(GetTickCount64()) + L"_" + std::to_wstring(sequence);
            if (NCryptCreatePersistedKey(provider_, &key_, NCRYPT_RSA_ALGORITHM, container_.c_str(), 0, NCRYPT_OVERWRITE_KEY_FLAG) != ERROR_SUCCESS)
                throw std::runtime_error("Could not create temporary CNG TLS key");
            DWORD bits = 2048;
            if (NCryptSetProperty(key_, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&bits), sizeof(bits), 0) != ERROR_SUCCESS ||
                NCryptFinalizeKey(key_, 0) != ERROR_SUCCESS)
                throw std::runtime_error("Could not finalize temporary CNG TLS key");

            DWORD encoded_size = 0;
            if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=SavLink ephemeral session", CERT_X500_NAME_STR, nullptr, nullptr, &encoded_size, nullptr))
                throw std::runtime_error("Could not encode ephemeral certificate subject");
            std::vector<BYTE> encoded(encoded_size);
            if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=SavLink ephemeral session", CERT_X500_NAME_STR, nullptr, encoded.data(), &encoded_size, nullptr))
                throw std::runtime_error("Could not encode ephemeral certificate subject");
            CERT_NAME_BLOB subject{encoded_size, encoded.data()};
            CRYPT_ALGORITHM_IDENTIFIER signature_algorithm{const_cast<LPSTR>(szOID_RSA_SHA256RSA), 0, nullptr};
            cert_ = CertCreateSelfSignCertificate(static_cast<HCRYPTPROV_OR_NCRYPT_KEY_HANDLE>(key_), &subject, 0, nullptr, &signature_algorithm, nullptr, nullptr, nullptr);
            if (!cert_)
                throw std::runtime_error("Could not create ephemeral self-signed TLS certificate; Win32 error " + std::to_string(GetLastError()));
        }
        ~EphemeralCertificate()
        {
            if (cert_) CertFreeCertificateContext(cert_);
            if (key_) NCryptDeleteKey(key_, 0);
            if (provider_) NCryptFreeObject(provider_);
        }
        PCCERT_CONTEXT get() const { return cert_; }
    private:
        NCRYPT_PROV_HANDLE provider_{};
        NCRYPT_KEY_HANDLE key_{};
        std::wstring container_;
        PCCERT_CONTEXT cert_{};
    };

    class Credentials
    {
    public:
        Credentials(bool server, PCCERT_CONTEXT certificate)
        {
            SCH_CREDENTIALS cred{};
            cred.dwVersion = SCH_CREDENTIALS_VERSION;
            PCCERT_CONTEXT certs[1]{certificate};
            if (server) { cred.cCreds = 1; cred.paCred = certs; cred.dwFlags = SCH_CRED_DISABLE_RECONNECTS | SCH_USE_STRONG_CRYPTO; }
            else { cred.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO; }

            // Explicitly disable TLS versions below 1.3. No plaintext or legacy fallback.
            TLS_PARAMETERS params{};
            params.grbitDisabledProtocols =
                SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_2_SERVER |
                SP_PROT_TLS1_1_CLIENT | SP_PROT_TLS1_1_SERVER |
                SP_PROT_TLS1_CLIENT | SP_PROT_TLS1_SERVER |
                SP_PROT_SSL3_CLIENT | SP_PROT_SSL3_SERVER;
            cred.cTlsParameters = 1;
            cred.pTlsParameters = &params;
            check_status(AcquireCredentialsHandleA(nullptr, const_cast<char*>(UNISP_NAME_A),
                server ? SECPKG_CRED_INBOUND : SECPKG_CRED_OUTBOUND, nullptr,
                &cred, nullptr, nullptr, &handle_, &expiry_), "AcquireCredentialsHandle(TLS 1.3)");
            valid_ = true;
        }
        ~Credentials() { if (valid_) FreeCredentialsHandle(&handle_); }
        CredHandle* get() { return &handle_; }
    private:
        CredHandle handle_{};
        TimeStamp expiry_{};
        bool valid_{};
    };

    class SecurityContext
    {
    public:
        ~SecurityContext() { if (valid_) DeleteSecurityContext(&handle_); }
        CtxtHandle* get() { return &handle_; }
        bool valid() const { return valid_; }
        void mark() { valid_ = true; }
    private:
        CtxtHandle handle_{};
        bool valid_{};
    };

    void send_token(Socket s, SecBuffer& token)
    {
        if (token.cbBuffer && token.pvBuffer) send_all(s, token.pvBuffer, token.cbBuffer);
        if (token.pvBuffer) FreeContextBuffer(token.pvBuffer);
    }

    void tls_handshake(Socket s, bool server, Credentials& credentials, SecurityContext& context)
    {
        std::vector<BYTE> incoming;
        incoming.reserve(64 * 1024);
        bool first = true;
        if (server) {
            std::array<BYTE, 16 * 1024> initial{};
            const int n = recv(s, reinterpret_cast<char*>(initial.data()), static_cast<int>(initial.size()), 0);
            if (n <= 0) throw std::runtime_error("TLS client hello was not received");
            incoming.insert(incoming.end(), initial.begin(), initial.begin() + n);
            first = false;
        }
        for (int round = 0; round < 32; ++round)
        {
            SecBuffer in_buffers[2]{};
            SecBuffer& in_buffer = in_buffers[0];
            SecBufferDesc in_desc{};
            if (!first) {
                in_buffer.BufferType = SECBUFFER_TOKEN;
                in_buffer.pvBuffer = incoming.data();
                in_buffer.cbBuffer = static_cast<unsigned long>(incoming.size());
                in_desc.ulVersion = SECBUFFER_VERSION;
                in_buffers[1].BufferType = SECBUFFER_EMPTY;
                in_desc.cBuffers = 2;
                in_desc.pBuffers = in_buffers;
            }

            SecBuffer out_buffer{};
            out_buffer.BufferType = SECBUFFER_TOKEN;
            SecBufferDesc out_desc{SECBUFFER_VERSION, 1, &out_buffer};
            ULONG attrs = 0;
            SECURITY_STATUS status;
            if (server) {
                status = AcceptSecurityContext(credentials.get(), context.valid() ? context.get() : nullptr,
                    first ? nullptr : &in_desc, accept_flags, SECURITY_NATIVE_DREP,
                    context.get(), &out_desc, &attrs, nullptr);
            } else {
                status = InitializeSecurityContextW(credentials.get(), context.valid() ? context.get() : nullptr,
                    const_cast<wchar_t*>(L"SavLink"), stream_flags, 0, SECURITY_NATIVE_DREP,
                    first ? nullptr : &in_desc, 0, context.get(), &out_desc, &attrs, nullptr);
            }
            {
                char status_hex[16]{};
                std::snprintf(status_hex, sizeof(status_hex), "0x%08lx", static_cast<unsigned long>(status));
                const std::string handshake_event = std::string("[TLS-DIAG] role=") +
                    (server ? "server" : "client") + " round=" + std::to_string(round + 1) +
                    " input_bytes=" + std::to_string(first ? 0 : incoming.size()) +
                    " status=" + status_hex + " output_token_bytes=" +
                    std::to_string(out_buffer.cbBuffer) + " context_valid=" +
                    (context.valid() ? "yes" : "no");
                diagnostic_log(handshake_event);
                if (std::getenv("SAVLINK_DEBUG")) std::cerr << handshake_event << "\n";
            }
            if (!context.valid() && (status == SEC_I_CONTINUE_NEEDED || status == SEC_E_OK || status == SEC_E_INCOMPLETE_MESSAGE))
                context.mark();
            if (!first && status != SEC_E_INCOMPLETE_MESSAGE) {
                std::size_t extra = 0;
                for (const auto& item : in_buffers) if (item.BufferType == SECBUFFER_EXTRA) extra = item.cbBuffer;
                if (extra > incoming.size()) throw std::runtime_error("Invalid Schannel extra-buffer length");
                if (extra) incoming.erase(incoming.begin(), incoming.end() - static_cast<std::ptrdiff_t>(extra));
                else incoming.clear();
            }
            send_token(s, out_buffer);

            if (status == SEC_E_OK) {
                if (!server) {
                    SecPkgContext_ConnectionInfo info{};
                    check_status(QueryContextAttributesW(context.get(), SECPKG_ATTR_CONNECTION_INFO, &info), "Query TLS connection info");
                    if (info.dwProtocol != SP_PROT_TLS1_3_CLIENT)
                        throw std::runtime_error("TLS 1.3 is mandatory; negotiated protocol was rejected");
                } else {
                    SecPkgContext_ConnectionInfo info{};
                    check_status(QueryContextAttributesW(context.get(), SECPKG_ATTR_CONNECTION_INFO, &info), "Query TLS connection info");
                    if (info.dwProtocol != SP_PROT_TLS1_3_SERVER)
                        throw std::runtime_error("TLS 1.3 is mandatory; negotiated protocol was rejected");
                }
                return;
            }
            if (status != SEC_I_CONTINUE_NEEDED && status != SEC_E_INCOMPLETE_MESSAGE)
                check_status(status, server ? "AcceptSecurityContext" : "InitializeSecurityContext");
            if (status == SEC_E_INCOMPLETE_MESSAGE || status == SEC_I_CONTINUE_NEEDED) {
                std::array<BYTE, 16 * 1024> chunk{};
                const int n = recv(s, reinterpret_cast<char*>(chunk.data()), static_cast<int>(chunk.size()), 0);
                if (n <= 0) {
                    const int socket_error = WSAGetLastError();
                    throw std::runtime_error(std::string("[TLS-DIAG] role=") + (server ? "server" : "client") +
                        " recv failed after round " + std::to_string(round + 1) +
                        "; result=" + std::to_string(n) +
                        "; WSAGetLastError=" + std::to_string(socket_error) +
                        "; buffered_input=" + std::to_string(incoming.size()));
                }
                const std::string receive_event = std::string("[TLS-DIAG] role=") +
                    (server ? "server" : "client") + " recv_after_round=" +
                    std::to_string(round + 1) + " bytes=" + std::to_string(n);
                diagnostic_log(receive_event);
                if (std::getenv("SAVLINK_DEBUG")) std::cerr << receive_event << "\n";
                incoming.insert(incoming.end(), chunk.begin(), chunk.begin() + n);
                first = false;
            }
        }
        throw std::runtime_error("TLS handshake exceeded its bounded round count");
    }

    class TlsStream
    {
    public:
        TlsStream(Socket s, CtxtHandle* context) : socket_(s), context_(context)
        {
            check_status(QueryContextAttributesW(context_, SECPKG_ATTR_STREAM_SIZES, &sizes_), "Query TLS stream sizes");
        }

        void write(const std::vector<std::uint8_t>& data)
        {
            constexpr std::size_t send_batch_limit = 256 * 1024;
            std::vector<BYTE> pending;
            pending.reserve(send_batch_limit);
            std::size_t offset = 0;
            while (offset < data.size()) {
                const auto count = std::min<std::size_t>(data.size() - offset, sizes_.cbMaximumMessage);
                std::vector<BYTE> buffer(sizes_.cbHeader + count + sizes_.cbTrailer);
                std::memcpy(buffer.data() + sizes_.cbHeader, data.data() + offset, count);
                SecBuffer b[4]{};
                b[0] = {sizes_.cbHeader, SECBUFFER_STREAM_HEADER, buffer.data()};
                b[1] = {static_cast<unsigned long>(count), SECBUFFER_DATA, buffer.data() + sizes_.cbHeader};
                b[2] = {sizes_.cbTrailer, SECBUFFER_STREAM_TRAILER, buffer.data() + sizes_.cbHeader + count};
                b[3] = {0, SECBUFFER_EMPTY, nullptr};
                SecBufferDesc desc{SECBUFFER_VERSION, 4, b};
                check_status(EncryptMessage(context_, 0, &desc, 0), "EncryptMessage");
                const auto total = b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer;
                if(!pending.empty() && pending.size()+total>send_batch_limit) {
                    send_all(socket_, pending.data(), pending.size());
                    pending.clear();
                }
                pending.insert(pending.end(), buffer.data(), buffer.data()+total);
                offset += count;
            }
            if(!pending.empty()) send_all(socket_, pending.data(), pending.size());
        }

        void read_exact(std::uint8_t* output, std::size_t wanted)
        {
            std::size_t copied = 0;
            while (copied < wanted) {
                if (plain_offset_ < plain_.size()) {
                    const auto n = (std::min)(wanted - copied, plain_.size() - plain_offset_);
                    std::memcpy(output + copied, plain_.data() + plain_offset_, n);
                    copied += n;
                    plain_offset_ += n;
                    continue;
                }
                plain_.clear();
                plain_offset_ = 0;

                if (cipher_.empty() || cipher_needs_more_) {
                    std::array<BYTE, 64 * 1024> chunk{};
                    const int n = recv(socket_, reinterpret_cast<char*>(chunk.data()), static_cast<int>(chunk.size()), 0);
                    if (n <= 0) throw std::runtime_error("TLS peer disconnected or read timed out");
                    if (cipher_.size() + static_cast<std::size_t>(n) > 128 * 1024)
                        throw std::runtime_error("TLS record buffer exceeded its safety limit");
                    cipher_.insert(cipher_.end(), chunk.begin(), chunk.begin() + n);
                    cipher_needs_more_ = false;
                }

                SecBuffer b[4]{};
                b[0] = {static_cast<unsigned long>(cipher_.size()), SECBUFFER_DATA, cipher_.data()};
                b[1] = {0, SECBUFFER_EMPTY, nullptr};
                b[2] = {0, SECBUFFER_EMPTY, nullptr};
                b[3] = {0, SECBUFFER_EMPTY, nullptr};
                SecBufferDesc desc{SECBUFFER_VERSION, 4, b};
                const auto status = DecryptMessage(context_, &desc, 0, nullptr);
                if (status == SEC_E_INCOMPLETE_MESSAGE) {
                    cipher_needs_more_ = true;
                    continue;
                }
                if (status == SEC_I_CONTEXT_EXPIRED)
                    throw std::runtime_error("TLS close-notify received");
                if (status == SEC_I_RENEGOTIATE)
                    throw std::runtime_error("Unexpected TLS 1.3 post-handshake control message; renegotiation is not enabled");
                check_status(status, "DecryptMessage");

                std::vector<BYTE> extra_bytes;
                for (const auto& item : b) {
                    if (item.BufferType == SECBUFFER_DATA && item.cbBuffer) {
                        const auto* begin = static_cast<const BYTE*>(item.pvBuffer);
                        plain_.assign(begin, begin + item.cbBuffer);
                    } else if (item.BufferType == SECBUFFER_EXTRA && item.cbBuffer) {
                        const auto* begin = static_cast<const BYTE*>(item.pvBuffer);
                        extra_bytes.assign(begin, begin + item.cbBuffer);
                    }
                }
                cipher_.swap(extra_bytes);
                if (plain_.empty()) {
                    if (cipher_.empty()) cipher_needs_more_ = true;
                    continue;
                }
            }
        }
    private:
        Socket socket_;
        CtxtHandle* context_;
        SecPkgContext_StreamSizes sizes_{};
        std::vector<BYTE> plain_;
        std::vector<BYTE> cipher_;
        bool cipher_needs_more_{};
        std::size_t plain_offset_{};
    };

    void send_blob(TlsStream& tls, const std::vector<std::uint8_t>& bytes)
    {
        if (bytes.size() > 4096) throw std::runtime_error("Authentication message too large");
        const std::uint32_t n = static_cast<std::uint32_t>(bytes.size());
        std::vector<std::uint8_t> frame{static_cast<std::uint8_t>(n >> 24), static_cast<std::uint8_t>(n >> 16),
            static_cast<std::uint8_t>(n >> 8), static_cast<std::uint8_t>(n)};
        frame.insert(frame.end(), bytes.begin(), bytes.end());
        tls.write(frame);
    }

    std::vector<std::uint8_t> recv_blob(TlsStream& tls, std::size_t expected)
    {
        std::array<std::uint8_t, 4> h{};
        tls.read_exact(h.data(), h.size());
        const std::uint32_t n = (std::uint32_t(h[0]) << 24) | (std::uint32_t(h[1]) << 16) | (std::uint32_t(h[2]) << 8) | h[3];
        if (n != expected || n > 4096) throw std::runtime_error("Unexpected authentication message length");
        std::vector<std::uint8_t> result(n);
        tls.read_exact(result.data(), result.size());
        return result;
    }

    std::vector<std::uint8_t> nonce()
    {
        std::vector<std::uint8_t> result(savlink::session::nonce_size);
        if (BCryptGenRandom(nullptr, result.data(), static_cast<ULONG>(result.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
            throw std::runtime_error("Windows cryptographic random generator failed");
        return result;
    }

    void send_hello(TlsStream& tls, const std::string& id, const std::vector<std::uint8_t>& random)
    {
        if (id.size() > 128) throw std::runtime_error("Device ID too long");
        std::vector<std::uint8_t> msg{static_cast<std::uint8_t>(id.size() >> 8), static_cast<std::uint8_t>(id.size())};
        msg.insert(msg.end(), id.begin(), id.end());
        msg.insert(msg.end(), random.begin(), random.end());
        tls.write(msg);
    }

    std::pair<std::string, std::vector<std::uint8_t>> recv_hello(TlsStream& tls)
    {
        std::array<std::uint8_t, 2> h{};
        tls.read_exact(h.data(), 2);
        const std::size_t id_size = (std::size_t(h[0]) << 8) | h[1];
        if (!id_size || id_size > 128) throw std::runtime_error("Invalid peer device ID length");
        std::vector<std::uint8_t> rest(id_size + savlink::session::nonce_size);
        tls.read_exact(rest.data(), rest.size());
        std::string id(rest.begin(), rest.begin() + static_cast<std::ptrdiff_t>(id_size));
        std::vector<std::uint8_t> random(rest.begin() + static_cast<std::ptrdiff_t>(id_size), rest.end());
        return {id, random};
    }

    savlink::trust::TrustedPeer require_pin(const std::string& id)
    {
        const auto peers = savlink::trust::list_trusted_peers();
        const auto it = std::find_if(peers.begin(), peers.end(), [&](const auto& p) { return p.device_id == id; });
        if (it == peers.end() || it->public_key_hex.empty() || it->public_key_hex == "-")
            throw std::runtime_error("Peer is not trusted with a full pinned public key: " + id);
        return *it;
    }

    std::vector<std::uint8_t> export_key(CtxtHandle* context)
    {
        auto label = std::string(exporter_label);
        SecPkgContext_KeyingMaterialInfo info{};
        info.cbLabel = static_cast<WORD>(label.size() + 1);
        info.pszLabel = label.data();
        info.cbContextValue = 0;
        info.pbContextValue = nullptr;
        info.cbKeyingMaterial = static_cast<DWORD>(savlink::session::exporter_size);
        check_status(SetContextAttributesA(context, SECPKG_ATTR_KEYING_MATERIAL_INFO, &info, sizeof(info)), "Set TLS exporter parameters");
        SecPkgContext_KeyingMaterial material{};
        check_status(QueryContextAttributesA(context, SECPKG_ATTR_KEYING_MATERIAL, &material), "Export TLS session keying material");
        if (material.cbKeyingMaterial != savlink::session::exporter_size || !material.pbKeyingMaterial)
            throw std::runtime_error("Schannel returned an invalid TLS exporter length");
        std::vector<std::uint8_t> result(material.pbKeyingMaterial, material.pbKeyingMaterial + material.cbKeyingMaterial);
        FreeContextBuffer(material.pbKeyingMaterial);
        return result;
    }

    void authenticate(TlsStream& tls, CtxtHandle* context, bool server)
    {
        const auto local = savlink::identity::load_or_create_identity();
        std::string client_id, server_id;
        std::vector<std::uint8_t> client_nonce, server_nonce;
        if (server) {
            auto remote = recv_hello(tls);
            client_id = remote.first; client_nonce = std::move(remote.second);
            server_id = local.device_id; server_nonce = nonce();
            send_hello(tls, server_id, server_nonce);
        } else {
            client_id = local.device_id; client_nonce = nonce();
            send_hello(tls, client_id, client_nonce);
            auto remote = recv_hello(tls);
            server_id = remote.first; server_nonce = std::move(remote.second);
        }
        if (client_id == server_id) throw std::runtime_error("Refusing self-connection");
        const auto exporter = export_key(context);
        const auto transcript = savlink::session::build_auth_transcript(client_id, server_id, exporter, client_nonce, server_nonce);
        if (server) {
            const auto pin = require_pin(client_id);
            auto client_signature = recv_blob(tls, 64);
            if (!savlink::identity::verify_signature(pin.public_key_hex, transcript, client_signature))
                throw std::runtime_error("Client device signature invalid; session rejected");
            send_blob(tls, savlink::identity::sign_challenge(transcript));
        } else {
            send_blob(tls, savlink::identity::sign_challenge(transcript));
            const auto pin = require_pin(server_id);
            auto server_signature = recv_blob(tls, 64);
            if (!savlink::identity::verify_signature(pin.public_key_hex, transcript, server_signature))
                throw std::runtime_error("Server device signature invalid; session rejected");
        }
        std::cout << "TLS 1.3 encrypted channel established.\n";
        std::cout << "Mutual SavLink device identity verified against pinned public keys.\n";
        std::cout << "Authenticated session ready. Filesystem access is enabled only in share mode.\n";
    }


    void send_protocol_frame(TlsStream& tls, const savlink::protocol::Frame& frame)
    {
        tls.write(savlink::protocol::encode_frame(frame));
    }

    savlink::protocol::Frame receive_protocol_frame(TlsStream& tls)
    {
        std::array<std::uint8_t, savlink::protocol::header_size> header{};
        tls.read_exact(header.data(), header.size());
        const std::uint32_t payload_size =
            (std::uint32_t(header[20]) << 24) | (std::uint32_t(header[21]) << 16) |
            (std::uint32_t(header[22]) << 8) | std::uint32_t(header[23]);
        if (payload_size > savlink::protocol::max_payload_size)
            throw std::runtime_error("Filesystem frame exceeds protocol payload limit");
        std::vector<std::uint8_t> bytes(header.begin(), header.end());
        bytes.resize(header.size() + payload_size);
        if (payload_size)
            tls.read_exact(bytes.data() + header.size(), payload_size);
        return savlink::protocol::decode_frame(bytes);
    }

    void put_u16(std::vector<std::uint8_t>& out, std::uint16_t value)
    {
        out.push_back(static_cast<std::uint8_t>(value >> 8));
        out.push_back(static_cast<std::uint8_t>(value));
    }
    void put_u32(std::vector<std::uint8_t>& out, std::uint32_t value)
    {
        for (int shift = 24; shift >= 0; shift -= 8)
            out.push_back(static_cast<std::uint8_t>(value >> shift));
    }
    void put_u64(std::vector<std::uint8_t>& out, std::uint64_t value)
    {
        for (int shift = 56; shift >= 0; shift -= 8)
            out.push_back(static_cast<std::uint8_t>(value >> shift));
    }
    std::uint16_t take_u16(const std::vector<std::uint8_t>& in, std::size_t& pos)
    {
        if (pos + 2 > in.size()) throw std::runtime_error("Truncated filesystem request");
        const auto value = static_cast<std::uint16_t>((in[pos] << 8) | in[pos + 1]);
        pos += 2; return value;
    }
    std::uint32_t take_u32(const std::vector<std::uint8_t>& in, std::size_t& pos)
    {
        if (pos + 4 > in.size()) throw std::runtime_error("Truncated filesystem request");
        std::uint32_t value = 0;
        for (int i = 0; i < 4; ++i) value = (value << 8) | in[pos++];
        return value;
    }
    std::uint64_t take_u64(const std::vector<std::uint8_t>& in, std::size_t& pos)
    {
        if (pos + 8 > in.size()) throw std::runtime_error("Truncated filesystem request");
        std::uint64_t value = 0;
        for (int i = 0; i < 8; ++i) value = (value << 8) | in[pos++];
        return value;
    }

    void serve_filesystem(TlsStream& tls, const std::filesystem::path& root, bool allow_write)
    {
        savlink::filesystem::ReadOnlyShare share(root);
        std::cout << (allow_write ? "Read/write share root: " : "Read-only share root: ")
                  << share.root().string() << "\n";
        for (;;)
        {
            const auto request = receive_protocol_frame(tls);
            if (request.flags != 0)
                throw std::runtime_error("Client sent invalid request flags");

            try
            {
                savlink::protocol::Frame response;
                response.opcode = savlink::protocol::Opcode::response;
                response.flags = savlink::protocol::response_flag;
                response.request_id = request.request_id;

                if (request.opcode == savlink::protocol::Opcode::list)
                {
                    if (request.payload.size() > 4096)
                        throw std::length_error("LIST path exceeds 4096 bytes");
                    const std::string path(request.payload.begin(), request.payload.end());
                    const auto entries = share.list(path);
                    put_u32(response.payload, static_cast<std::uint32_t>(entries.size()));
                    for (const auto& entry : entries)
                    {
                        if (entry.name.size() > 65535)
                            throw std::length_error("Directory entry name is too long");
                        put_u16(response.payload, static_cast<std::uint16_t>(entry.name.size()));
                        response.payload.insert(response.payload.end(), entry.name.begin(), entry.name.end());
                        response.payload.push_back(entry.is_directory ? 1 : 0);
                        put_u64(response.payload, entry.size);
                    }
                    if (response.payload.size() > savlink::protocol::max_payload_size)
                        throw std::length_error("Directory listing exceeds one protocol frame");
                }
                else if (request.opcode == savlink::protocol::Opcode::stat)
                {
                    const auto path = savlink::fsproto::decode_path(request.payload);
                    const auto info = share.stat_path(path.path);
                    savlink::fsproto::Metadata metadata;
                    metadata.type = info.is_directory
                        ? savlink::fsproto::EntryType::directory
                        : savlink::fsproto::EntryType::file;
                    metadata.size = info.size;
                    metadata.modified_unix_ns = info.modified_unix_ns;
                    metadata.attributes = info.attributes;
                    response.payload = savlink::fsproto::encode_metadata(metadata);
                }
                else if (request.opcode == savlink::protocol::Opcode::open)
                {
                    const auto open = savlink::fsproto::decode_open(request.payload);
                    if (open.access == savlink::fsproto::AccessMode::read)
                    {
                        if (open.create != savlink::fsproto::CreateMode::open_existing)
                            throw std::runtime_error("Read-only OPEN must use open_existing");
                        const auto handle = share.open_read(open.path);
                        response.payload = savlink::fsproto::encode_handle({handle});
                    }
                    else
                    {
                        if (!allow_write)
                            throw std::runtime_error("This share is read-only; owner has not enabled write access");
                        const auto disposition = static_cast<std::uint8_t>(open.create);
                        const auto handle = open.access == savlink::fsproto::AccessMode::write
                            ? share.open_write(open.path, disposition)
                            : share.open_read_write(open.path, disposition);
                        response.payload = savlink::fsproto::encode_handle({handle});
                    }
                }
                else if (request.opcode == savlink::protocol::Opcode::make_directory)
                {
                    if (!allow_write)
                        throw std::runtime_error("This share is read-only; owner has not enabled write access");
                    const auto path = savlink::fsproto::decode_path(request.payload);
                    share.create_directory(path.path);
                }
                else if (request.opcode == savlink::protocol::Opcode::rename)
                {
                    if (!allow_write)
                        throw std::runtime_error("This share is read-only; owner has not enabled write access");
                    const auto rename = savlink::fsproto::decode_rename(request.payload);
                    share.rename_path(rename.source, rename.destination, rename.replace_existing);
                }
                else if (request.opcode == savlink::protocol::Opcode::remove)
                {
                    if (!allow_write)
                        throw std::runtime_error("This share is read-only; owner has not enabled write access");
                    const auto remove = savlink::fsproto::decode_remove(request.payload);
                    share.remove_path(remove.path, remove.recursive);
                }
                else if (request.opcode == savlink::protocol::Opcode::write)
                {
                    if (!allow_write)
                        throw std::runtime_error("This share is read-only; owner has not enabled write access");
                    const auto write = savlink::fsproto::decode_write(request.payload);
                    const auto count = share.write_handle(write.handle, write.offset, write.bytes);
                    put_u32(response.payload, count);
                }
                else if (request.opcode == savlink::protocol::Opcode::flush)
                {
                    if (!allow_write)
                        throw std::runtime_error("This share is read-only; owner has not enabled write access");
                    const auto handle = savlink::fsproto::decode_handle(request.payload);
                    share.flush_handle(handle.handle);
                }
                else if (request.opcode == savlink::protocol::Opcode::lock)
                {
                    const auto lock = savlink::fsproto::decode_lock(request.payload);
                    share.lock_handle(lock.handle, lock.offset, lock.length, lock.exclusive);
                }
                else if (request.opcode == savlink::protocol::Opcode::unlock)
                {
                    const auto lock = savlink::fsproto::decode_lock(request.payload);
                    share.unlock_handle(lock.handle, lock.offset, lock.length);
                }
                else if (request.opcode == savlink::protocol::Opcode::read)
                {
                    const auto read = savlink::fsproto::decode_read(request.payload);
                    response.payload = share.read_handle(read.handle, read.offset, read.length);
                }
                else if (request.opcode == savlink::protocol::Opcode::close)
                {
                    if (!request.payload.empty())
                    {
                        const auto handle = savlink::fsproto::decode_handle(request.payload);
                        share.close_handle(handle.handle);
                    }
                    else
                    {
                        send_protocol_frame(tls, response);
                        std::cout << "Remote client closed the filesystem session.\n";
                        break;
                    }
                }
                else
                {
                    throw std::runtime_error("Operation is not enabled in this read-only filesystem milestone");
                }
                send_protocol_frame(tls, response);
            }
            catch (const std::exception& error)
            {
                savlink::protocol::Frame failure;
                failure.opcode = savlink::protocol::Opcode::error;
                failure.flags = savlink::protocol::response_flag;
                failure.request_id = request.request_id;
                const std::string message = error.what();
                failure.payload.assign(message.begin(), message.end());
                send_protocol_frame(tls, failure);
            }
        }
    }

    void client_list_and_read(TlsStream& tls, const std::string& filename)
    {
        if (filename.empty() || filename.size() > (std::numeric_limits<std::uint16_t>::max)() ||
            filename.find_first_of("/\\\\") != std::string::npos ||
            filename == "." || filename == ".." || filename.find('\0') != std::string::npos)
            throw std::invalid_argument("Filename must be a valid root-level name no longer than 65535 bytes");

        savlink::protocol::Frame list_request;
        list_request.opcode = savlink::protocol::Opcode::list;
        list_request.request_id = 1;
        send_protocol_frame(tls, list_request);
        const auto listing = receive_protocol_frame(tls);
        if (listing.request_id != 1 || listing.flags != savlink::protocol::response_flag)
            throw std::runtime_error("Unexpected LIST response");
        if (listing.opcode == savlink::protocol::Opcode::error)
            throw std::runtime_error(std::string(listing.payload.begin(), listing.payload.end()));
        if (listing.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Peer returned an invalid LIST response");

        std::size_t pos = 0;
        const auto count = take_u32(listing.payload, pos);
        std::uint64_t file_size = 0;
        bool found = false;
        std::cout << "Remote shared directory:\n";
        for (std::uint32_t i = 0; i < count; ++i)
        {
            const auto name_size = take_u16(listing.payload, pos);
            if (pos + name_size + 9 > listing.payload.size())
                throw std::runtime_error("Malformed directory listing response");
            const std::string name(listing.payload.begin() + static_cast<std::ptrdiff_t>(pos),
                                   listing.payload.begin() + static_cast<std::ptrdiff_t>(pos + name_size));
            pos += name_size;
            const bool is_directory = listing.payload[pos++] != 0;
            const auto size = take_u64(listing.payload, pos);
            std::cout << (is_directory ? "[DIR]  " : "[FILE] ") << name;
            if (!is_directory) std::cout << " (" << size << " bytes)";
            std::cout << '\n';
            if (name == filename && !is_directory) { found = true; file_size = size; }
        }
        if (pos != listing.payload.size())
            throw std::runtime_error("Directory listing contains trailing bytes");
        if (!found) throw std::runtime_error("Requested file was not found in the shared root");
        std::cout << "\nReading remote file: " << filename << " (" << file_size << " bytes)\n";
        std::uint64_t request_id = 2;
        savlink::protocol::Frame open_request;
        open_request.opcode = savlink::protocol::Opcode::open;
        open_request.request_id = request_id++;
        open_request.payload = savlink::fsproto::encode_open({
            filename, savlink::fsproto::AccessMode::read,
            savlink::fsproto::CreateMode::open_existing});
        send_protocol_frame(tls, open_request);
        const auto open_response = receive_protocol_frame(tls);
        if (open_response.request_id != open_request.request_id ||
            open_response.flags != savlink::protocol::response_flag)
            throw std::runtime_error("Unexpected OPEN response");
        if (open_response.opcode == savlink::protocol::Opcode::error)
            throw std::runtime_error(std::string(open_response.payload.begin(), open_response.payload.end()));
        if (open_response.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Peer returned an invalid OPEN response");
        const auto file_handle = savlink::fsproto::decode_handle(open_response.payload).handle;

        constexpr std::uint32_t chunk_size = 1024U * 1024U;
        std::uint64_t offset = 0;
        while (offset < file_size)
        {
            const auto length = static_cast<std::uint32_t>(
                std::min<std::uint64_t>(chunk_size, file_size - offset));
            savlink::protocol::Frame read_request;
            read_request.opcode = savlink::protocol::Opcode::read;
            read_request.request_id = request_id++;
            read_request.payload = savlink::fsproto::encode_read({file_handle, offset, length});
            send_protocol_frame(tls, read_request);
            const auto response = receive_protocol_frame(tls);
            if (response.request_id != read_request.request_id || response.flags != savlink::protocol::response_flag)
                throw std::runtime_error("Unexpected READ response");
            if (response.opcode == savlink::protocol::Opcode::error)
                throw std::runtime_error(std::string(response.payload.begin(), response.payload.end()));
            if (response.opcode != savlink::protocol::Opcode::response || response.payload.size() != length)
                throw std::runtime_error("Peer returned an invalid READ response");
            std::cout.write(reinterpret_cast<const char*>(response.payload.data()),
                            static_cast<std::streamsize>(response.payload.size()));
            if (!std::cout) throw std::runtime_error("Could not write received bytes to console");
            offset += length;
        }
        std::cout << "\n\nRemote read completed successfully.\n";
        savlink::protocol::Frame close_handle_request;
        close_handle_request.opcode = savlink::protocol::Opcode::close;
        close_handle_request.request_id = request_id++;
        close_handle_request.payload = savlink::fsproto::encode_handle({file_handle});
        send_protocol_frame(tls, close_handle_request);
        const auto handle_close_response = receive_protocol_frame(tls);
        if (handle_close_response.opcode != savlink::protocol::Opcode::response ||
            handle_close_response.flags != savlink::protocol::response_flag ||
            handle_close_response.request_id != close_handle_request.request_id)
            throw std::runtime_error("Remote file handle close was not acknowledged");

        savlink::protocol::Frame close_request;
        close_request.opcode = savlink::protocol::Opcode::close;
        close_request.request_id = request_id;
        send_protocol_frame(tls, close_request);
        const auto close_response = receive_protocol_frame(tls);
        if (close_response.opcode != savlink::protocol::Opcode::response ||
            close_response.flags != savlink::protocol::response_flag ||
            close_response.request_id != request_id)
            throw std::runtime_error("Remote filesystem close was not acknowledged");
    }

    void send_close_notify(Socket socket, bool server, Credentials& credentials, SecurityContext& context)
    {
        DWORD shutdown_token = SCHANNEL_SHUTDOWN;
        SecBuffer control_buffer{sizeof(shutdown_token), SECBUFFER_TOKEN, &shutdown_token};
        SecBufferDesc control_desc{SECBUFFER_VERSION, 1, &control_buffer};
        check_status(ApplyControlToken(context.get(), &control_desc), "Apply TLS shutdown token");

        SecBuffer output{};
        output.BufferType = SECBUFFER_TOKEN;
        SecBufferDesc output_desc{SECBUFFER_VERSION, 1, &output};
        ULONG attributes = 0;
        SECURITY_STATUS status;
        if (server) {
            status = AcceptSecurityContext(credentials.get(), context.get(), nullptr,
                accept_flags, SECURITY_NATIVE_DREP, context.get(), &output_desc, &attributes, nullptr);
        } else {
            status = InitializeSecurityContextA(credentials.get(), context.get(), const_cast<char*>("SavLink"),
                stream_flags, 0, SECURITY_NATIVE_DREP, nullptr, 0, context.get(),
                &output_desc, &attributes, nullptr);
        }
        if (status != SEC_E_OK && status != SEC_I_CONTEXT_EXPIRED)
            check_status(status, "Generate TLS close-notify");
        send_token(socket, output);
    }
    SocketHandle connect_loopback_or_host(const char* host, std::uint16_t port)
    {
        addrinfo hints{}; hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM; hints.ai_protocol = IPPROTO_TCP;
        addrinfo* list = nullptr;
        const auto service = std::to_string(port);
        if (getaddrinfo(host, service.c_str(), &hints, &list) != 0) throw std::runtime_error("Could not resolve secure peer address");
        SocketHandle result;
        bool connected = false;
        for (auto* p = list; p; p = p->ai_next) {
            Socket s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (s == invalid_socket) continue;
            u_long nonblocking=1;
            ioctlsocket(s,FIONBIO,&nonblocking);
            const int rc=connect(s,p->ai_addr,static_cast<int>(p->ai_addrlen));
            if(rc==0) connected=true;
            else if(WSAGetLastError()==WSAEWOULDBLOCK || WSAGetLastError()==WSAEINPROGRESS) {
                fd_set write_set; FD_ZERO(&write_set); FD_SET(s,&write_set);
                timeval timeout{3,0};
                if(select(0,nullptr,&write_set,nullptr,&timeout)>0) {
                    int error=0; int size=sizeof(error);
                    getsockopt(s,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&error),&size);
                    connected=(error==0);
                }
            }
            nonblocking=0;
            ioctlsocket(s,FIONBIO,&nonblocking);
            if(connected) { result=SocketHandle(s); break; }
            closesocket(s);
        }
        freeaddrinfo(list);
        if(!connected) {
            throw std::runtime_error("Could not connect to secure listener within 3 seconds");
        }
        set_timeouts(result.get());
        return result;
    }
}

namespace savlink::secure
{
    struct RemoteError : std::runtime_error
    {
        using std::runtime_error::runtime_error;
    };

    struct RemoteFilesystemClient::Impl
    {
        Winsock runtime;
        std::string host;
        std::uint16_t port{};
        SocketHandle connection;
        std::unique_ptr<Credentials> credentials;
        std::unique_ptr<SecurityContext> context;
        std::unique_ptr<TlsStream> tls;
        std::mutex mutex;
        std::uint64_t next_request_id{1};
        // Readable without the mutex, so status checks never wait for a request in flight.
        std::atomic<std::uint64_t> session_generation{0};
        std::atomic<std::uint64_t> live_generation{0};   // 0 while disconnected
        std::chrono::steady_clock::time_point last_connect_failure{};
        bool closed{};

        Impl(const char* target_host, std::uint16_t target_port)
            : host(target_host ? target_host : ""), port(target_port)
        {
            connect_session();
        }

        // Unique across all clients and reconnects in this process, so a file handle
        // can only ever match the session that issued it.
        static std::uint64_t next_generation() noexcept
        {
            static std::atomic<std::uint32_t> sequence{0};
            std::uint32_t value = ++sequence;
            while (value == 0) value = ++sequence;
            return value;
        }

        void reset_session() noexcept
        {
            const auto previous_generation = live_generation.exchange(0);
            if (previous_generation != 0)
            {
                try {
                    diagnostic_log("client session reset peer=" + host + ":" + std::to_string(port) +
                        " generation=" + std::to_string(previous_generation));
                } catch (...) {}
            }
            tls.reset();
            context.reset();
            credentials.reset();
            connection = SocketHandle{};
        }

        void connect_session()
        {
            reset_session();
            diagnostic_log("client connect attempt peer=" + host + ":" + std::to_string(port));
            if (last_connect_failure.time_since_epoch().count() != 0 &&
                std::chrono::steady_clock::now() - last_connect_failure < std::chrono::seconds(5))
            {
                diagnostic_log("client connect deferred by per-client 5-second cooldown peer=" +
                    host + ":" + std::to_string(port));
                throw std::runtime_error("Secure peer connection recently failed; retry deferred for 5 seconds");
            }
            SocketHandle conn;
            try { conn = connect_loopback_or_host(host.c_str(), port); }
            catch (const std::exception& error) {
                last_connect_failure = std::chrono::steady_clock::now();
                diagnostic_log("TCP connect failed peer=" + host + ":" + std::to_string(port) +
                    " reason=" + error.what());
                throw;
            }
            catch (...) {
                last_connect_failure = std::chrono::steady_clock::now();
                diagnostic_log("TCP connect failed with an unknown exception peer=" +
                    host + ":" + std::to_string(port));
                throw;
            }
            diagnostic_log("TCP connected peer=" + host + ":" + std::to_string(port));
            auto creds = std::make_unique<Credentials>(false, nullptr);
            auto ctx = std::make_unique<SecurityContext>();
            try { tls_handshake(conn.get(), false, *creds, *ctx); }
            catch (const std::exception& error) {
                diagnostic_log("TLS 1.3 handshake failed peer=" + host + ":" + std::to_string(port) +
                    " reason=" + error.what());
                throw;
            }
            diagnostic_log("TLS 1.3 handshake completed peer=" + host + ":" + std::to_string(port));
            auto stream = std::make_unique<TlsStream>(conn.get(), ctx->get());
            try { authenticate(*stream, ctx->get(), false); }
            catch (const std::exception& error) {
                diagnostic_log("peer authentication failed peer=" + host + ":" + std::to_string(port) +
                    " reason=" + error.what());
                throw;
            }
            diagnostic_log("peer authentication succeeded peer=" + host + ":" + std::to_string(port));
            connection = std::move(conn);
            credentials = std::move(creds);
            context = std::move(ctx);
            tls = std::move(stream);
            next_request_id = 1;
            const auto generation = next_generation();
            session_generation = generation;
            live_generation = generation;
            diagnostic_log("authenticated session established peer=" + host + ":" +
                std::to_string(port) + " generation=" + std::to_string(generation));
        }

        savlink::protocol::Frame call(savlink::protocol::Opcode opcode,
                                      const std::vector<std::uint8_t>& payload = {},
                                      bool allow_reconnect_retry = false,
                                      std::uint64_t required_generation = 0,
                                      std::uint64_t* used_generation = nullptr)
        {
            std::lock_guard lock(mutex);
            if (closed)
                throw std::runtime_error("SavLink remote filesystem session is closed");

            for (int attempt = 0; attempt < 2; ++attempt)
            {
                // A server handle is meaningless on any other connection: never send it there.
                if (required_generation && (!tls || session_generation != required_generation))
                    throw std::runtime_error("Unknown or closed session file handle (connection was reset)");
                if (!tls)
                    connect_session();

                try
                {
                    savlink::protocol::Frame request;
                    request.opcode = opcode;
                    request.request_id = next_request_id++;
                    request.payload = payload;
                    send_protocol_frame(*tls, request);
                    auto response = receive_protocol_frame(*tls);
                    if (response.request_id != request.request_id ||
                        response.flags != savlink::protocol::response_flag)
                        throw std::runtime_error("Remote filesystem returned a mismatched response");
                    if (response.opcode == savlink::protocol::Opcode::error)
                        throw RemoteError(std::string(response.payload.begin(), response.payload.end()));
                    if (response.opcode != savlink::protocol::Opcode::response)
                        throw std::runtime_error("Remote filesystem returned an invalid response opcode");
                    if (used_generation) *used_generation = session_generation;
                    return response;
                }
                catch (const RemoteError& error)
                {
                    diagnostic_log("remote peer rejected filesystem request opcode=" +
                        std::to_string(static_cast<unsigned int>(opcode)) +
                        " generation=" + std::to_string(session_generation.load()) +
                        " reason=" + error.what());
                    throw;
                }
                catch (const std::exception& error)
                {
                    diagnostic_log("transport request failed opcode=" +
                        std::to_string(static_cast<unsigned int>(opcode)) +
                        " generation=" + std::to_string(session_generation.load()) +
                        " reason=" + error.what());
                    // Transport or TLS stream failed; drop the broken session so subsequent
                    // operations can re-establish a clean TLS 1.3 connection.
                    reset_session();
                    if (!allow_reconnect_retry || attempt != 0)
                        throw;
                }
                catch (...)
                {
                    diagnostic_log("transport request failed with an unknown exception opcode=" +
                        std::to_string(static_cast<unsigned int>(opcode)));
                    reset_session();
                    if (!allow_reconnect_retry || attempt != 0)
                        throw;
                }
            }
            throw std::runtime_error("SavLink remote filesystem request failed");
        }

        void shutdown() noexcept
        {
            std::lock_guard lock(mutex);
            if (closed) return;
            closed = true;
            try
            {
                if (tls && credentials && context)
                {
                    savlink::protocol::Frame request;
                    request.opcode = savlink::protocol::Opcode::close;
                    request.request_id = next_request_id++;
                    send_protocol_frame(*tls, request);
                    const auto response = receive_protocol_frame(*tls);
                    if (response.request_id == request.request_id &&
                        response.opcode == savlink::protocol::Opcode::response &&
                        response.flags == savlink::protocol::response_flag)
                        send_close_notify(connection.get(), false, *credentials, *context);
                }
            }
            catch (...) {}
            reset_session();
        }
    };

    RemoteFilesystemClient::RemoteFilesystemClient(const char* host, std::uint16_t port)
        : impl_(std::make_unique<Impl>(host, port)) {}
    RemoteFilesystemClient::~RemoteFilesystemClient()
    {
        if (impl_) impl_->shutdown();
    }
    RemoteFilesystemClient::RemoteFilesystemClient(RemoteFilesystemClient&&) noexcept = default;
    RemoteFilesystemClient& RemoteFilesystemClient::operator=(RemoteFilesystemClient&&) noexcept = default;

    std::vector<fsproto::DirectoryEntry> RemoteFilesystemClient::list(const std::string& path)
    {
        const std::vector<std::uint8_t> payload(path.begin(), path.end());
        const auto response = impl_->call(protocol::Opcode::list, payload, true);
        std::size_t pos = 0;
        const auto count = take_u32(response.payload, pos);
        if (count > 10000) throw std::runtime_error("Remote directory listing exceeds entry limit");
        std::vector<fsproto::DirectoryEntry> entries;
        entries.reserve(count);
        for (std::uint32_t i = 0; i < count; ++i)
        {
            const auto length = take_u16(response.payload, pos);
            if (pos + length + 9 > response.payload.size())
                throw std::runtime_error("Remote directory listing is truncated");
            fsproto::DirectoryEntry entry;
            entry.name.assign(response.payload.begin() + static_cast<std::ptrdiff_t>(pos),
                              response.payload.begin() + static_cast<std::ptrdiff_t>(pos + length));
            pos += length;
            const auto type = response.payload[pos++];
            if (type > 1) throw std::runtime_error("Remote directory entry has invalid type");
            entry.metadata.type = type ? fsproto::EntryType::directory : fsproto::EntryType::file;
            entry.metadata.size = take_u64(response.payload, pos);
            entries.push_back(std::move(entry));
        }
        if (pos != response.payload.size())
            throw std::runtime_error("Remote directory listing contains trailing bytes");
        return entries;
    }

    fsproto::Metadata RemoteFilesystemClient::stat(const std::string& path)
    {
        return fsproto::decode_metadata(impl_->call(protocol::Opcode::stat,
            fsproto::encode_path({path}), true).payload);
    }

    std::uint64_t RemoteFilesystemClient::open(const fsproto::OpenRequest& request)
    {
        const bool retry_safe = request.access == fsproto::AccessMode::read &&
            request.create == fsproto::CreateMode::open_existing;
        std::uint64_t generation = 0;
        const auto handle = fsproto::decode_handle(impl_->call(protocol::Opcode::open,
            fsproto::encode_open(request), retry_safe, 0, &generation).payload).handle;
        if (handle > 0xffffffffULL) throw std::runtime_error("Remote file handle is out of range");
        return (generation << 32) | handle;
    }

    std::vector<std::uint8_t> RemoteFilesystemClient::read(std::uint64_t handle,
        std::uint64_t offset, std::uint32_t length)
    {
        return impl_->call(protocol::Opcode::read,
            fsproto::encode_read({handle & 0xffffffffULL, offset, length}), false, handle >> 32).payload;
    }

    std::uint32_t RemoteFilesystemClient::write(std::uint64_t handle,
        std::uint64_t offset, const std::vector<std::uint8_t>& bytes)
    {
        const auto payload = impl_->call(protocol::Opcode::write,
            fsproto::encode_write({handle & 0xffffffffULL, offset, bytes}), false, handle >> 32).payload;
        std::size_t pos = 0;
        const auto written = take_u32(payload, pos);
        if (pos != payload.size()) throw std::runtime_error("Invalid remote WRITE acknowledgement");
        return written;
    }

    void RemoteFilesystemClient::flush(std::uint64_t handle)
    {
        (void)impl_->call(protocol::Opcode::flush, fsproto::encode_handle({handle & 0xffffffffULL}), false, handle >> 32);
    }

    void RemoteFilesystemClient::close(std::uint64_t handle)
    {
        (void)impl_->call(protocol::Opcode::close, fsproto::encode_handle({handle & 0xffffffffULL}), false, handle >> 32);
    }

    void RemoteFilesystemClient::make_directory(const std::string& path)
    {
        (void)impl_->call(protocol::Opcode::make_directory, fsproto::encode_path({path}));
    }

    void RemoteFilesystemClient::rename(const std::string& source,
        const std::string& destination, bool replace_existing)
    {
        (void)impl_->call(protocol::Opcode::rename,
            fsproto::encode_rename({source, destination, replace_existing}));
    }

    void RemoteFilesystemClient::remove(const std::string& path, bool recursive)
    {
        (void)impl_->call(protocol::Opcode::remove, fsproto::encode_remove({path, recursive}));
    }

    void RemoteFilesystemClient::lock(std::uint64_t handle, std::uint64_t offset,
        std::uint64_t length, bool exclusive)
    {
        (void)impl_->call(protocol::Opcode::lock,
            fsproto::encode_lock({handle & 0xffffffffULL, offset, length, exclusive}), false, handle >> 32);
    }

    void RemoteFilesystemClient::unlock(std::uint64_t handle, std::uint64_t offset,
        std::uint64_t length)
    {
        (void)impl_->call(protocol::Opcode::unlock,
            fsproto::encode_lock({handle & 0xffffffffULL, offset, length, false}), false, handle >> 32);
    }

    bool RemoteFilesystemClient::handle_is_current(std::uint64_t handle) const noexcept
    {
        const auto live_generation = impl_->live_generation.load();
        // Generation zero is reserved for the disconnected state and is never
        // issued to a valid remote handle.
        return handle != 0 && live_generation != 0 && (handle >> 32) == live_generation;
    }

    std::uint64_t RemoteFilesystemClient::session_generation() const noexcept
    {
        return impl_->session_generation.load();
    }
}

namespace savlink::secure
{
    void run_secure_listener(std::uint16_t port)
    {
        Winsock runtime;
        SocketHandle listener(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        BOOL reuse = TRUE;
        setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
        sockaddr_in address{}; address.sin_family = AF_INET; address.sin_port = htons(port); address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(listener.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 || listen(listener.get(), 1) != 0)
            throw std::runtime_error("Could not bind loopback-only secure listener");
        std::cout << "SavLink TLS 1.3 listener on 127.0.0.1:" << port << " (loopback only)\n";
        SocketHandle connection(accept(listener.get(), nullptr, nullptr));
        set_timeouts(connection.get());
        EphemeralCertificate certificate;
        Credentials credentials(true, certificate.get());
        SecurityContext context;
        tls_handshake(connection.get(), true, credentials, context);
        TlsStream tls(connection.get(), context.get());
        authenticate(tls, context.get(), true);
        send_close_notify(connection.get(), true, credentials, context);
    }


    void run_share_listener(std::uint16_t port, const std::filesystem::path& root, bool allow_lan, bool allow_write)
    {
        const auto startup_started = std::chrono::steady_clock::now();
        savlink::filesystem::ReadOnlyShare validated_share(root);
        Winsock runtime;
        SocketHandle listener(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        BOOL reuse = TRUE;
        setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR,
                   reinterpret_cast<const char*>(&reuse), sizeof(reuse));
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        address.sin_addr.s_addr = htonl(allow_lan ? INADDR_ANY : INADDR_LOOPBACK);
        if (bind(listener.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
            listen(listener.get(), SOMAXCONN) != 0)
            throw std::runtime_error("Could not bind filesystem listener on the requested interface");

        // A LAN share must announce the same TCP port it is actually listening on.
        // The announcer refreshes IPv4 interfaces so a cable plugged in after startup
        // (and its later APIPA address) becomes discoverable without restarting SavLink.
        std::jthread announcer;
        if (allow_lan)
        {
            announcer = std::jthread([port](std::stop_token stop)
            {
                try
                {
                    savlink::network::announce_presence(port, stop);
                }
                catch (const std::exception& error)
                {
                    std::cerr << "SavLink discovery announcer stopped: " << error.what() << "\n";
                }
            });
        }

        std::cout << (allow_write ? "SavLink read/write share service on " : "SavLink read-only share service on ")
                  << (allow_lan ? "all network interfaces" : "127.0.0.1") << ":" << port
                  << (allow_lan ? " (LAN mode; TLS and trusted-peer authentication required)\n" : " (loopback only)\n");
        std::cout << (allow_write ? "Owner enabled read/write access.\n" : "Owner enabled read-only access.\n");
        std::cout << "Approved share: " << validated_share.root().string() << "\n";
        auto active_clients = std::make_shared<std::atomic<unsigned int>>(0);
        // Create the server certificate and Schannel credentials once per listener.
        // Do not report readiness until the TLS endpoint can actually accept clients.
        auto server_certificate = std::make_shared<EphemeralCertificate>();
        auto server_credentials = std::make_shared<Credentials>(true, server_certificate->get());
        const auto startup_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - startup_started).count();
        diagnostic_log(std::string("share listener ready port=") + std::to_string(port) +
            " startup_ms=" + std::to_string(startup_ms) +
            " scope=" + (allow_lan ? "LAN" : "loopback") +
            " access=" + (allow_write ? "read-write" : "read-only"));
        std::cout << "Accepting up to 16 concurrent authenticated client sessions. Press Ctrl+C to stop. "
                  << "(startup " << startup_ms << " ms)\n" << std::flush;
        const auto approved_root = validated_share.root();
        for (;;)
        {
            sockaddr_in peer_address{};
            int peer_address_length = sizeof(peer_address);
            const Socket accepted = accept(listener.get(),
                reinterpret_cast<sockaddr*>(&peer_address), &peer_address_length);
            if (accepted == invalid_socket)
                continue;
            char peer_ip[INET_ADDRSTRLEN]{};
            inet_ntop(AF_INET, &peer_address.sin_addr, peer_ip, sizeof(peer_ip));
            const std::string peer_label = std::string(peer_ip[0] ? peer_ip : "unknown") +
                ":" + std::to_string(ntohs(peer_address.sin_port));
            diagnostic_log("server accepted TCP peer=" + peer_label +
                " listener_port=" + std::to_string(port));
            if (active_clients->fetch_add(1) >= 16)
            {
                active_clients->fetch_sub(1);
                closesocket(accepted);
                std::cerr << "SavLink client limit reached; connection rejected.\n";
                continue;
            }
            try
            {
                SocketHandle connection(accepted);
                std::thread([connection = std::move(connection), approved_root, peer_label,
                             allow_write, active_clients, server_credentials]() mutable
                {
                    struct ClientCounter
                    {
                        std::shared_ptr<std::atomic<unsigned int>> count;
                        ~ClientCounter() { count->fetch_sub(1); }
                    } counter{active_clients};
                    try
                    {
                        set_timeouts(connection.get());
                        SecurityContext context;
                        std::unique_ptr<TlsStream> tls;
                        {
                            // Unauthenticated peers get 30 seconds in total.
                            std::mutex deadline_mutex;
                            std::condition_variable_any deadline_cv;
                            std::jthread watchdog([&, s = connection.get()](std::stop_token stop) {
                                std::unique_lock lock(deadline_mutex);
                                deadline_cv.wait_for(lock, stop, std::chrono::seconds(30), [] { return false; });
                                if (!stop.stop_requested()) shutdown(s, SD_BOTH);
                            });
                            tls_handshake(connection.get(), true, *server_credentials, context);
                            diagnostic_log("server TLS 1.3 handshake completed peer=" + peer_label);
                            tls = std::make_unique<TlsStream>(connection.get(), context.get());
                            authenticate(*tls, context.get(), true);
                            diagnostic_log("server peer authentication succeeded peer=" + peer_label);
                        }
                        const DWORD idle_timeout = 600000;
                        setsockopt(connection.get(), SOL_SOCKET, SO_RCVTIMEO,
                                   reinterpret_cast<const char*>(&idle_timeout), sizeof(idle_timeout));
                        serve_filesystem(*tls, approved_root, allow_write);
                        send_close_notify(connection.get(), true, *server_credentials, context);
                        diagnostic_log("server client session closed cleanly");
                    }
                    catch (const std::exception& error)
                    {
                        diagnostic_log(std::string("server client session failed: ") + error.what());
                        std::cerr << "SavLink client session ended: " << error.what() << "\n";
                    }
                    catch (...)
                    {
                        diagnostic_log("server client session failed with an unknown exception");
                    }
                }).detach();
            }
            catch (...)
            {
                active_clients->fetch_sub(1);
                throw;
            }
        }
    }

    void run_share_client(const char* host, std::uint16_t port, const std::string& filename)
    {
        Winsock runtime;
        auto connection = connect_loopback_or_host(host, port);
        Credentials credentials(false, nullptr);
        SecurityContext context;
        tls_handshake(connection.get(), false, credentials, context);
        TlsStream tls(connection.get(), context.get());
        authenticate(tls, context.get(), false);
        client_list_and_read(tls, filename);
        send_close_notify(connection.get(), false, credentials, context);
    }

    void run_share_put_client(const char* host, std::uint16_t port,
                              const std::filesystem::path& local_file,
                              const std::string& remote_path)
    {
        if (remote_path.empty() || remote_path.size() > savlink::fsproto::max_path_bytes ||
            remote_path.find('\0') != std::string::npos)
            throw std::invalid_argument("Remote path is empty or too long");
        std::error_code size_error;
        const auto total_size = std::filesystem::file_size(local_file, size_error);
        if (size_error) throw std::runtime_error("Could not determine local file size");
        std::ifstream input(local_file, std::ios::binary);
        if (!input) throw std::runtime_error("Could not open local file for upload");

        Winsock runtime;
        auto connection = connect_loopback_or_host(host, port);
        Credentials credentials(false, nullptr);
        SecurityContext context;
        tls_handshake(connection.get(), false, credentials, context);
        TlsStream tls(connection.get(), context.get());
        authenticate(tls, context.get(), false);

        std::uint64_t request_id = 1;
        savlink::protocol::Frame open_request;
        open_request.opcode = savlink::protocol::Opcode::open;
        open_request.request_id = request_id++;
        open_request.payload = savlink::fsproto::encode_open({
            remote_path, savlink::fsproto::AccessMode::write,
            savlink::fsproto::CreateMode::create_always});
        send_protocol_frame(tls, open_request);
        const auto open_response = receive_protocol_frame(tls);
        if (open_response.request_id != open_request.request_id ||
            open_response.flags != savlink::protocol::response_flag)
            throw std::runtime_error("Unexpected remote OPEN response");
        if (open_response.opcode == savlink::protocol::Opcode::error)
            throw std::runtime_error(std::string(open_response.payload.begin(), open_response.payload.end()));
        if (open_response.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Peer returned an invalid OPEN response");
        const auto handle = savlink::fsproto::decode_handle(open_response.payload).handle;

        constexpr std::size_t chunk_size = 1024U * 1024U;
        std::vector<std::uint8_t> buffer(chunk_size);
        std::uint64_t offset = 0;
        while (offset < total_size)
        {
            const auto wanted = static_cast<std::size_t>(
                std::min<std::uint64_t>(chunk_size, total_size - offset));
            input.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(wanted));
            if (input.gcount() != static_cast<std::streamsize>(wanted))
                throw std::runtime_error("Local file changed or upload read was interrupted");
            savlink::fsproto::WriteRequest write;
            write.handle = handle;
            write.offset = offset;
            write.bytes.assign(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(wanted));
            savlink::protocol::Frame write_request;
            write_request.opcode = savlink::protocol::Opcode::write;
            write_request.request_id = request_id++;
            write_request.payload = savlink::fsproto::encode_write(write);
            send_protocol_frame(tls, write_request);
            const auto write_response = receive_protocol_frame(tls);
            if (write_response.request_id != write_request.request_id ||
                write_response.flags != savlink::protocol::response_flag)
                throw std::runtime_error("Unexpected remote WRITE response");
            if (write_response.opcode == savlink::protocol::Opcode::error)
                throw std::runtime_error(std::string(write_response.payload.begin(), write_response.payload.end()));
            if (write_response.opcode != savlink::protocol::Opcode::response ||
                write_response.payload.size() != 4)
                throw std::runtime_error("Peer returned an invalid WRITE acknowledgement");
            std::size_t ack_pos = 0;
            const auto written = take_u32(write_response.payload, ack_pos);
            if (written != wanted) throw std::runtime_error("Remote WRITE acknowledged an incomplete chunk");
            offset += written;
            std::cout << "\rUploaded " << offset << " / " << total_size << " bytes" << std::flush;
        }

        savlink::protocol::Frame flush_request;
        flush_request.opcode = savlink::protocol::Opcode::flush;
        flush_request.request_id = request_id++;
        flush_request.payload = savlink::fsproto::encode_handle({handle});
        send_protocol_frame(tls, flush_request);
        const auto flush_response = receive_protocol_frame(tls);
        if (flush_response.request_id != flush_request.request_id ||
            flush_response.flags != savlink::protocol::response_flag ||
            flush_response.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Remote FLUSH failed");

        savlink::protocol::Frame close_handle;
        close_handle.opcode = savlink::protocol::Opcode::close;
        close_handle.request_id = request_id++;
        close_handle.payload = savlink::fsproto::encode_handle({handle});
        send_protocol_frame(tls, close_handle);
        const auto close_handle_response = receive_protocol_frame(tls);
        if (close_handle_response.request_id != close_handle.request_id ||
            close_handle_response.flags != savlink::protocol::response_flag ||
            close_handle_response.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Remote file handle close failed");

        savlink::protocol::Frame close_session;
        close_session.opcode = savlink::protocol::Opcode::close;
        close_session.request_id = request_id;
        send_protocol_frame(tls, close_session);
        const auto close_session_response = receive_protocol_frame(tls);
        if (close_session_response.request_id != close_session.request_id ||
            close_session_response.flags != savlink::protocol::response_flag ||
            close_session_response.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Remote filesystem session close failed");
        send_close_notify(connection.get(), false, credentials, context);
        std::cout << "\nUpload completed and remote file flushed: " << remote_path << "\n";
    }

    void run_share_rename_client(const char* host, std::uint16_t port,
                                  const std::string& source,
                                  const std::string& destination,
                                  bool replace_existing)
    {
        if (source.empty() || destination.empty() ||
            source.size() > savlink::fsproto::max_path_bytes ||
            destination.size() > savlink::fsproto::max_path_bytes ||
            source.find('\0') != std::string::npos ||
            destination.find('\0') != std::string::npos)
            throw std::invalid_argument("Rename paths are empty or too long");
        Winsock runtime;
        auto connection = connect_loopback_or_host(host, port);
        Credentials credentials(false, nullptr);
        SecurityContext context;
        tls_handshake(connection.get(), false, credentials, context);
        TlsStream tls(connection.get(), context.get());
        authenticate(tls, context.get(), false);

        savlink::protocol::Frame request;
        request.opcode = savlink::protocol::Opcode::rename;
        request.request_id = 1;
        request.payload = savlink::fsproto::encode_rename({source, destination, replace_existing});
        send_protocol_frame(tls, request);
        const auto response = receive_protocol_frame(tls);
        if (response.request_id != request.request_id ||
            response.flags != savlink::protocol::response_flag)
            throw std::runtime_error("Unexpected remote RENAME response");
        if (response.opcode == savlink::protocol::Opcode::error)
            throw std::runtime_error(std::string(response.payload.begin(), response.payload.end()));
        if (response.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Peer returned an invalid RENAME response");

        savlink::protocol::Frame close_session;
        close_session.opcode = savlink::protocol::Opcode::close;
        close_session.request_id = 2;
        send_protocol_frame(tls, close_session);
        const auto close_response = receive_protocol_frame(tls);
        if (close_response.request_id != close_session.request_id ||
            close_response.flags != savlink::protocol::response_flag ||
            close_response.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Remote filesystem session close failed");
        send_close_notify(connection.get(), false, credentials, context);
        std::cout << "Remote rename/move completed: " << source << " -> " << destination << "\n";
    }

    void run_share_remove_client(const char* host, std::uint16_t port,
                                 const std::string& remote_path)
    {
        if (remote_path.empty() || remote_path.size() > savlink::fsproto::max_path_bytes ||
            remote_path.find('\0') != std::string::npos)
            throw std::invalid_argument("Remote removal path is empty or too long");
        Winsock runtime;
        auto connection = connect_loopback_or_host(host, port);
        Credentials credentials(false, nullptr);
        SecurityContext context;
        tls_handshake(connection.get(), false, credentials, context);
        TlsStream tls(connection.get(), context.get());
        authenticate(tls, context.get(), false);

        savlink::protocol::Frame request;
        request.opcode = savlink::protocol::Opcode::remove;
        request.request_id = 1;
        request.payload = savlink::fsproto::encode_remove({remote_path, false});
        send_protocol_frame(tls, request);
        const auto response = receive_protocol_frame(tls);
        if (response.request_id != request.request_id ||
            response.flags != savlink::protocol::response_flag)
            throw std::runtime_error("Unexpected remote REMOVE response");
        if (response.opcode == savlink::protocol::Opcode::error)
            throw std::runtime_error(std::string(response.payload.begin(), response.payload.end()));
        if (response.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Peer returned an invalid REMOVE response");

        savlink::protocol::Frame close_session;
        close_session.opcode = savlink::protocol::Opcode::close;
        close_session.request_id = 2;
        send_protocol_frame(tls, close_session);
        const auto close_response = receive_protocol_frame(tls);
        if (close_response.request_id != close_session.request_id ||
            close_response.flags != savlink::protocol::response_flag ||
            close_response.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Remote filesystem session close failed");
        send_close_notify(connection.get(), false, credentials, context);
        std::cout << "Remote file/empty-directory removed: " << remote_path << "\n";
    }

    void run_share_stat_client(const char* host, std::uint16_t port,
                               const std::string& remote_path)
    {
        if (remote_path.size() > savlink::fsproto::max_path_bytes ||
            remote_path.find('\0') != std::string::npos)
            throw std::invalid_argument("Remote STAT path is too long or invalid");
        Winsock runtime;
        auto connection = connect_loopback_or_host(host, port);
        Credentials credentials(false, nullptr);
        SecurityContext context;
        tls_handshake(connection.get(), false, credentials, context);
        TlsStream tls(connection.get(), context.get());
        authenticate(tls, context.get(), false);

        savlink::protocol::Frame request;
        request.opcode = savlink::protocol::Opcode::stat;
        request.request_id = 1;
        request.payload = savlink::fsproto::encode_path({remote_path});
        send_protocol_frame(tls, request);
        const auto response = receive_protocol_frame(tls);
        if (response.request_id != request.request_id ||
            response.flags != savlink::protocol::response_flag)
            throw std::runtime_error("Unexpected remote STAT response");
        if (response.opcode == savlink::protocol::Opcode::error)
            throw std::runtime_error(std::string(response.payload.begin(), response.payload.end()));
        if (response.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Peer returned an invalid STAT response");
        const auto metadata = savlink::fsproto::decode_metadata(response.payload);
        std::cout << "Remote path: " << (remote_path.empty() ? "." : remote_path) << "\n"
                  << "Type: " << (metadata.type == savlink::fsproto::EntryType::directory ? "Directory" : "File") << "\n"
                  << "Size: " << metadata.size << " bytes\n"
                  << "Modified (Unix ns): " << metadata.modified_unix_ns << "\n"
                  << "Attributes: 0x" << std::hex << metadata.attributes << std::dec << "\n";

        savlink::protocol::Frame close_session;
        close_session.opcode = savlink::protocol::Opcode::close;
        close_session.request_id = 2;
        send_protocol_frame(tls, close_session);
        const auto close_response = receive_protocol_frame(tls);
        if (close_response.request_id != close_session.request_id ||
            close_response.flags != savlink::protocol::response_flag ||
            close_response.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Remote filesystem session close failed");
        send_close_notify(connection.get(), false, credentials, context);
    }

    void run_share_get_client(const char* host, std::uint16_t port,
                               const std::string& remote_path,
                               const std::filesystem::path& local_file)
    {
        if (remote_path.empty() || remote_path.size() > savlink::fsproto::max_path_bytes ||
            remote_path.find('\0') != std::string::npos)
            throw std::invalid_argument("Remote file path is empty or too long");
        if (std::filesystem::exists(local_file))
            throw std::invalid_argument("Local destination already exists; refusing to overwrite it");
        auto temporary = local_file;
        temporary += ".savlink.part";
        if (std::filesystem::exists(temporary))
            throw std::invalid_argument("Temporary download file already exists");

        const auto separator = remote_path.find_last_of("/\\");
        const std::string parent = separator == std::string::npos ? "" : remote_path.substr(0, separator);
        const std::string filename = separator == std::string::npos ? remote_path : remote_path.substr(separator + 1);
        if (filename.empty() || filename == "." || filename == "..")
            throw std::invalid_argument("Remote path must identify a file");

        try {
            Winsock runtime;
            auto connection = connect_loopback_or_host(host, port);
            Credentials credentials(false, nullptr);
            SecurityContext context;
            tls_handshake(connection.get(), false, credentials, context);
            TlsStream tls(connection.get(), context.get());
            authenticate(tls, context.get(), false);

            savlink::protocol::Frame list_request;
            list_request.opcode = savlink::protocol::Opcode::list;
            list_request.request_id = 1;
            list_request.payload.assign(parent.begin(), parent.end());
            send_protocol_frame(tls, list_request);
            const auto listing = receive_protocol_frame(tls);
            if (listing.request_id != 1 || listing.flags != savlink::protocol::response_flag)
                throw std::runtime_error("Unexpected remote LIST response");
            if (listing.opcode == savlink::protocol::Opcode::error)
                throw std::runtime_error(std::string(listing.payload.begin(), listing.payload.end()));
            if (listing.opcode != savlink::protocol::Opcode::response)
                throw std::runtime_error("Peer returned an invalid LIST response");

            std::size_t position = 0;
            const auto count = take_u32(listing.payload, position);
            std::uint64_t file_size = 0;
            bool found = false;
            for (std::uint32_t i = 0; i < count; ++i) {
                const auto name_size = take_u16(listing.payload, position);
                if (position + name_size + 9 > listing.payload.size())
                    throw std::runtime_error("Malformed remote directory listing");
                const std::string name(listing.payload.begin() + static_cast<std::ptrdiff_t>(position),
                    listing.payload.begin() + static_cast<std::ptrdiff_t>(position + name_size));
                position += name_size;
                const bool is_directory = listing.payload[position++] != 0;
                const auto size = take_u64(listing.payload, position);
                if (name == filename && !is_directory) {
                    found = true;
                    file_size = size;
                }
            }
            if (position != listing.payload.size())
                throw std::runtime_error("Remote directory listing contains trailing bytes");
            if (!found) throw std::runtime_error("Remote file was not found");

            savlink::protocol::Frame open_request;
            open_request.opcode = savlink::protocol::Opcode::open;
            open_request.request_id = 2;
            open_request.payload = savlink::fsproto::encode_open({
                remote_path, savlink::fsproto::AccessMode::read,
                savlink::fsproto::CreateMode::open_existing});
            send_protocol_frame(tls, open_request);
            const auto open_response = receive_protocol_frame(tls);
            if (open_response.request_id != 2 || open_response.flags != savlink::protocol::response_flag)
                throw std::runtime_error("Unexpected remote OPEN response");
            if (open_response.opcode == savlink::protocol::Opcode::error)
                throw std::runtime_error(std::string(open_response.payload.begin(), open_response.payload.end()));
            if (open_response.opcode != savlink::protocol::Opcode::response)
                throw std::runtime_error("Peer returned an invalid OPEN response");
            const auto handle = savlink::fsproto::decode_handle(open_response.payload).handle;

            std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
            if (!output) throw std::runtime_error("Could not create local temporary download file");
            constexpr std::uint32_t chunk_size = 1024U * 1024U;
            std::uint64_t offset = 0;
            std::uint64_t request_id = 3;
            while (offset < file_size) {
                const auto length = static_cast<std::uint32_t>(
                    std::min<std::uint64_t>(chunk_size, file_size - offset));
                savlink::protocol::Frame read_request;
                read_request.opcode = savlink::protocol::Opcode::read;
                read_request.request_id = request_id++;
                read_request.payload = savlink::fsproto::encode_read({handle, offset, length});
                send_protocol_frame(tls, read_request);
                const auto response = receive_protocol_frame(tls);
                if (response.request_id != read_request.request_id ||
                    response.flags != savlink::protocol::response_flag)
                    throw std::runtime_error("Unexpected remote READ response");
                if (response.opcode == savlink::protocol::Opcode::error)
                    throw std::runtime_error(std::string(response.payload.begin(), response.payload.end()));
                if (response.opcode != savlink::protocol::Opcode::response ||
                    response.payload.size() != length)
                    throw std::runtime_error("Remote READ returned an incomplete chunk");
                output.write(reinterpret_cast<const char*>(response.payload.data()),
                    static_cast<std::streamsize>(response.payload.size()));
                if (!output) throw std::runtime_error("Could not write downloaded bytes locally");
                offset += length;
                std::cout << "\rDownloaded " << offset << " / " << file_size << " bytes" << std::flush;
            }
            output.flush();
            if (!output) throw std::runtime_error("Could not flush local download file");
            output.close();

            savlink::protocol::Frame close_handle;
            close_handle.opcode = savlink::protocol::Opcode::close;
            close_handle.request_id = request_id++;
            close_handle.payload = savlink::fsproto::encode_handle({handle});
            send_protocol_frame(tls, close_handle);
            const auto handle_response = receive_protocol_frame(tls);
            if (handle_response.request_id != close_handle.request_id ||
                handle_response.flags != savlink::protocol::response_flag ||
                handle_response.opcode != savlink::protocol::Opcode::response)
                throw std::runtime_error("Remote file handle close failed");

            savlink::protocol::Frame close_session;
            close_session.opcode = savlink::protocol::Opcode::close;
            close_session.request_id = request_id;
            send_protocol_frame(tls, close_session);
            const auto session_response = receive_protocol_frame(tls);
            if (session_response.request_id != close_session.request_id ||
                session_response.flags != savlink::protocol::response_flag ||
                session_response.opcode != savlink::protocol::Opcode::response)
                throw std::runtime_error("Remote filesystem session close failed");
            // The filesystem CLOSE response is the authoritative completion
            // acknowledgement. A peer may close its TCP socket immediately after
            // sending its TLS close-notify, racing this client's best-effort
            // close-notify write. Commit the fully received temporary file first;
            // TLS shutdown failure must not discard a verified completed download.
            std::filesystem::rename(temporary, local_file);
            try {
                send_close_notify(connection.get(), false, credentials, context);
            } catch (const std::exception& error) {
                std::cerr << "SavLink: download completed; TLS shutdown was not acknowledged: "
                          << error.what() << "\n";
            }
            std::cout << "\nDownload complete: " << remote_path << " -> " << local_file.string() << "\n";
        }
        catch (...) {
            std::error_code ignored;
            std::filesystem::remove(temporary, ignored);
            throw;
        }
    }

    void run_share_mkdir_client(const char* host, std::uint16_t port,
                                const std::string& remote_path)
    {
        if (remote_path.empty() || remote_path.size() > savlink::fsproto::max_path_bytes ||
            remote_path.find('\0') != std::string::npos)
            throw std::invalid_argument("Remote directory path is empty or too long");

        Winsock runtime;
        auto connection = connect_loopback_or_host(host, port);
        Credentials credentials(false, nullptr);
        SecurityContext context;
        tls_handshake(connection.get(), false, credentials, context);
        TlsStream tls(connection.get(), context.get());
        authenticate(tls, context.get(), false);

        savlink::protocol::Frame request;
        request.opcode = savlink::protocol::Opcode::make_directory;
        request.request_id = 1;
        request.payload = savlink::fsproto::encode_path({remote_path});
        send_protocol_frame(tls, request);
        const auto response = receive_protocol_frame(tls);
        if (response.request_id != request.request_id ||
            response.flags != savlink::protocol::response_flag)
            throw std::runtime_error("Unexpected remote MKDIR response");
        if (response.opcode == savlink::protocol::Opcode::error)
            throw std::runtime_error(std::string(response.payload.begin(), response.payload.end()));
        if (response.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Peer returned an invalid MKDIR response");

        savlink::protocol::Frame close_session;
        close_session.opcode = savlink::protocol::Opcode::close;
        close_session.request_id = 2;
        send_protocol_frame(tls, close_session);
        const auto close_response = receive_protocol_frame(tls);
        if (close_response.request_id != close_session.request_id ||
            close_response.flags != savlink::protocol::response_flag ||
            close_response.opcode != savlink::protocol::Opcode::response)
            throw std::runtime_error("Remote filesystem session close failed");
        send_close_notify(connection.get(), false, credentials, context);
        std::cout << "Remote directory created: " << remote_path << "\n";
    }

    void run_secure_client(const char* host, std::uint16_t port)
    {
        Winsock runtime;
        auto connection = connect_loopback_or_host(host, port);
        Credentials credentials(false, nullptr);
        SecurityContext context;
        tls_handshake(connection.get(), false, credentials, context);
        TlsStream tls(connection.get(), context.get());
        authenticate(tls, context.get(), false);
        send_close_notify(connection.get(), false, credentials, context);
    }
}