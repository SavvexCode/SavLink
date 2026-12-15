#include "savlink/secure_transport.hpp"

#include "savlink/device_identity.hpp"
#include "savlink/device_signing.hpp"
#include "savlink/session_auth.hpp"
#include "savlink/trusted_peers.hpp"

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/rsa.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace
{
    constexpr int io_timeout_seconds = 20;
    constexpr std::string_view exporter_label = "EXPERIMENTAL-SAVLINK-SESSION-AUTH-v1";

    std::string ssl_error(const char* operation)
    {
        const unsigned long code = ERR_get_error();
        char buffer[256]{};
        if (code) ERR_error_string_n(code, buffer, sizeof(buffer));
        return std::string(operation) + " failed" + (code ? std::string(": ") + buffer : std::string{});
    }

    class SocketHandle
    {
    public:
        SocketHandle() = default;
        explicit SocketHandle(int value) : value_(value) {
            if (value_ < 0) throw std::runtime_error("Socket creation failed");
        }
        ~SocketHandle() { if (value_ >= 0) ::close(value_); }
        SocketHandle(const SocketHandle&) = delete;
        SocketHandle& operator=(const SocketHandle&) = delete;
        SocketHandle(SocketHandle&& other) noexcept : value_(other.value_) { other.value_ = -1; }
        SocketHandle& operator=(SocketHandle&& other) noexcept {
            if (this != &other) { if (value_ >= 0) ::close(value_); value_ = other.value_; other.value_ = -1; }
            return *this;
        }
        int get() const { return value_; }
    private:
        int value_;
    };

    void set_timeouts(int fd)
    {
        timeval timeout{io_timeout_seconds, 0};
        if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0)
            throw std::runtime_error("Could not configure socket timeouts");
    }

    SocketHandle connect_peer(const char* host, std::uint16_t port)
    {
        addrinfo hints{}; hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM; hints.ai_protocol = IPPROTO_TCP;
        addrinfo* list = nullptr;
        const auto service = std::to_string(port);
        if (getaddrinfo(host, service.c_str(), &hints, &list) != 0)
            throw std::runtime_error("Could not resolve secure peer address");
        SocketHandle connection;
        bool connected = false;
        for (auto* p = list; p; p = p->ai_next) {
            int fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (fd < 0) continue;
            if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0) {
                connection = SocketHandle(fd); connected = true; break;
            }
            ::close(fd);
        }
        freeaddrinfo(list);
        if (!connected) throw std::runtime_error("Could not connect to secure listener");
        set_timeouts(connection.get());
        return connection;
    }

    using SslContext = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
    using SslHandle = std::unique_ptr<SSL, decltype(&SSL_free)>;
    using KeyHandle = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using CertHandle = std::unique_ptr<X509, decltype(&X509_free)>;

    struct EphemeralCertificate
    {
        KeyHandle key{nullptr, EVP_PKEY_free};
        CertHandle certificate{nullptr, X509_free};
    };

    EphemeralCertificate make_ephemeral_certificate()
    {
        EVP_PKEY_CTX* raw_context = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
        if (!raw_context) throw std::runtime_error(ssl_error("Create RSA key context"));
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> key_context(raw_context, EVP_PKEY_CTX_free);
        EVP_PKEY* raw_key = nullptr;
        if (EVP_PKEY_keygen_init(key_context.get()) <= 0 ||
            EVP_PKEY_CTX_set_rsa_keygen_bits(key_context.get(), 2048) <= 0 ||
            EVP_PKEY_generate(key_context.get(), &raw_key) <= 0)
            throw std::runtime_error(ssl_error("Generate ephemeral TLS key"));

        EphemeralCertificate result;
        result.key.reset(raw_key);
        X509* raw_cert = X509_new();
        if (!raw_cert) throw std::runtime_error(ssl_error("Create ephemeral TLS certificate"));
        result.certificate.reset(raw_cert);
        if (X509_set_version(raw_cert, 2) != 1 ||
            ASN1_INTEGER_set(X509_get_serialNumber(raw_cert), 1) != 1 ||
            !X509_gmtime_adj(X509_getm_notBefore(raw_cert), -60) ||
            !X509_gmtime_adj(X509_getm_notAfter(raw_cert), 3600) ||
            X509_set_pubkey(raw_cert, result.key.get()) != 1)
            throw std::runtime_error(ssl_error("Populate ephemeral TLS certificate"));
        X509_NAME* name = X509_get_subject_name(raw_cert);
        const unsigned char common_name[] = "SavLink ephemeral session";
        if (X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, common_name, -1, -1, 0) != 1 ||
            X509_set_issuer_name(raw_cert, name) != 1 ||
            X509_sign(raw_cert, result.key.get(), EVP_sha256()) <= 0)
            throw std::runtime_error(ssl_error("Sign ephemeral TLS certificate"));
        return result;
    }

    SslContext make_context(bool server, EphemeralCertificate* ephemeral)
    {
        SslContext context(SSL_CTX_new(server ? TLS_server_method() : TLS_client_method()), SSL_CTX_free);
        if (!context) throw std::runtime_error(ssl_error("Create TLS context"));
        if (SSL_CTX_set_min_proto_version(context.get(), TLS1_3_VERSION) != 1 ||
            SSL_CTX_set_max_proto_version(context.get(), TLS1_3_VERSION) != 1)
            throw std::runtime_error(ssl_error("Require TLS 1.3"));
        SSL_CTX_set_options(context.get(), SSL_OP_NO_RENEGOTIATION);
        SSL_CTX_set_verify(context.get(), SSL_VERIFY_NONE, nullptr);
        if (server) {
            if (!ephemeral || SSL_CTX_use_certificate(context.get(), ephemeral->certificate.get()) != 1 ||
                SSL_CTX_use_PrivateKey(context.get(), ephemeral->key.get()) != 1 ||
                SSL_CTX_check_private_key(context.get()) != 1)
                throw std::runtime_error(ssl_error("Configure ephemeral TLS server certificate"));
        }
        return context;
    }

    class TlsStream
    {
    public:
        explicit TlsStream(SSL* ssl) : ssl_(ssl) {}
        void write(const std::vector<std::uint8_t>& data)
        {
            std::size_t offset = 0;
            while (offset < data.size()) {
                std::size_t written = 0;
                if (SSL_write_ex(ssl_, data.data() + offset, data.size() - offset, &written) != 1 || written == 0)
                    throw std::runtime_error(ssl_error("TLS write"));
                offset += written;
            }
        }
        void read_exact(std::uint8_t* output, std::size_t wanted)
        {
            std::size_t offset = 0;
            while (offset < wanted) {
                std::size_t received = 0;
                if (SSL_read_ex(ssl_, output + offset, wanted - offset, &received) != 1 || received == 0)
                    throw std::runtime_error(ssl_error("TLS read or peer disconnect"));
                offset += received;
            }
        }
        std::vector<std::uint8_t> exporter()
        {
            std::vector<std::uint8_t> result(savlink::session::exporter_size);
            if (SSL_export_keying_material(ssl_, result.data(), result.size(),
                exporter_label.data(), exporter_label.size(), nullptr, 0, 0) != 1)
                throw std::runtime_error(ssl_error("TLS exporter"));
            return result;
        }
        void shutdown()
        {
            const int first = SSL_shutdown(ssl_);
            if (first == 0) (void)SSL_shutdown(ssl_);
        }
    private:
        SSL* ssl_;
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
        std::vector<std::uint8_t> value(savlink::session::nonce_size);
        if (RAND_bytes(value.data(), static_cast<int>(value.size())) != 1)
            throw std::runtime_error(ssl_error("Generate session nonce"));
        return value;
    }

    void send_hello(TlsStream& tls, const std::string& id, const std::vector<std::uint8_t>& random)
    {
        if (id.empty() || id.size() > 128) throw std::runtime_error("Invalid local device ID length");
        std::vector<std::uint8_t> message{static_cast<std::uint8_t>(id.size() >> 8), static_cast<std::uint8_t>(id.size())};
        message.insert(message.end(), id.begin(), id.end());
        message.insert(message.end(), random.begin(), random.end());
        tls.write(message);
    }

    std::pair<std::string, std::vector<std::uint8_t>> recv_hello(TlsStream& tls)
    {
        std::array<std::uint8_t, 2> header{};
        tls.read_exact(header.data(), header.size());
        const std::size_t id_size = (std::size_t(header[0]) << 8) | header[1];
        if (!id_size || id_size > 128) throw std::runtime_error("Invalid peer device ID length");
        std::vector<std::uint8_t> tail(id_size + savlink::session::nonce_size);
        tls.read_exact(tail.data(), tail.size());
        std::string id(tail.begin(), tail.begin() + static_cast<std::ptrdiff_t>(id_size));
        std::vector<std::uint8_t> random(tail.begin() + static_cast<std::ptrdiff_t>(id_size), tail.end());
        return {id, random};
    }

    const savlink::trust::TrustedPeer& require_pin(const std::string& id)
    {
        static thread_local std::vector<savlink::trust::TrustedPeer> peers;
        peers = savlink::trust::list_trusted_peers();
        const auto it = std::find_if(peers.begin(), peers.end(), [&](const auto& peer) { return peer.device_id == id; });
        if (it == peers.end() || it->public_key_hex.empty() || it->public_key_hex == "-")
            throw std::runtime_error("Peer is not trusted with a full pinned public key: " + id);
        return *it;
    }

    void authenticate(TlsStream& tls, bool server)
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
        const auto exporter = tls.exporter();
        const auto transcript = savlink::session::build_auth_transcript(client_id, server_id, exporter, client_nonce, server_nonce);
        if (server) {
            const auto& pin = require_pin(client_id);
            const auto signature = recv_blob(tls, 64);
            if (!savlink::identity::verify_signature(pin.public_key_hex, transcript, signature))
                throw std::runtime_error("Client device signature invalid; session rejected");
            send_blob(tls, savlink::identity::sign_challenge(transcript));
        } else {
            send_blob(tls, savlink::identity::sign_challenge(transcript));
            const auto& pin = require_pin(server_id);
            const auto signature = recv_blob(tls, 64);
            if (!savlink::identity::verify_signature(pin.public_key_hex, transcript, signature))
                throw std::runtime_error("Server device signature invalid; session rejected");
        }
        std::cout << "TLS 1.3 encrypted channel established.\n";
        std::cout << "Mutual SavLink device identity verified against pinned public keys.\n";
        std::cout << "No filesystem operations are enabled by this phase-2 transport test.\n";
    }
}

namespace savlink::secure
{
    void run_secure_listener(std::uint16_t port)
    {
        SocketHandle listener(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        int reuse = 1;
        (void)setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        sockaddr_in address{}; address.sin_family = AF_INET; address.sin_port = htons(port); address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(listener.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
            listen(listener.get(), 1) != 0)
            throw std::runtime_error("Could not bind loopback-only secure listener");
        std::cout << "SavLink TLS 1.3 listener on 127.0.0.1:" << port << " (loopback only)\n";
        SocketHandle connection(::accept(listener.get(), nullptr, nullptr));
        set_timeouts(connection.get());
        auto ephemeral = make_ephemeral_certificate();
        auto context = make_context(true, &ephemeral);
        SslHandle ssl(SSL_new(context.get()), SSL_free);
        if (!ssl || SSL_set_fd(ssl.get(), connection.get()) != 1 || SSL_accept(ssl.get()) != 1)
            throw std::runtime_error(ssl_error("TLS 1.3 server handshake"));
        if (SSL_version(ssl.get()) != TLS1_3_VERSION) throw std::runtime_error("TLS 1.3 is mandatory");
        TlsStream tls(ssl.get());
        authenticate(tls, true);
        tls.shutdown();
    }

    void run_secure_client(const char* host, std::uint16_t port)
    {
        auto connection = connect_peer(host, port);
        auto context = make_context(false, nullptr);
        SslHandle ssl(SSL_new(context.get()), SSL_free);
        if (!ssl || SSL_set_fd(ssl.get(), connection.get()) != 1 || SSL_connect(ssl.get()) != 1)
            throw std::runtime_error(ssl_error("TLS 1.3 client handshake"));
        if (SSL_version(ssl.get()) != TLS1_3_VERSION) throw std::runtime_error("TLS 1.3 is mandatory");
        TlsStream tls(ssl.get());
        authenticate(tls, false);
        tls.shutdown();
    }
}
