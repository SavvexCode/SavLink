#include "savlink/pairing_transport.hpp"
#include "savlink/device_identity.hpp"
#include "savlink/device_signing.hpp"
#include "savlink/trusted_peers.hpp"
#include "savlink/network_discovery.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <bcrypt.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/random.h>
#include <unistd.h>
#include <openssl/evp.h>
#endif

namespace
{
#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket bad_socket = INVALID_SOCKET;
void close_socket(Socket s) { closesocket(s); }
#else
using Socket = int;
constexpr Socket bad_socket = -1;
void close_socket(Socket s) { ::close(s); }
#endif

struct Runtime
{
    Runtime() {
#ifdef _WIN32
        WSADATA data{};
        if (WSAStartup(MAKEWORD(2,2), &data) != 0) throw std::runtime_error("Winsock startup failed");
#endif
    }
    ~Runtime() {
#ifdef _WIN32
        WSACleanup();
#endif
    }
};

struct Handle
{
    Socket value{bad_socket};
    Handle() = default;
    explicit Handle(Socket s) : value(s) {
        if (s == bad_socket) throw std::runtime_error("Could not create socket");
    }
    ~Handle() { if (value != bad_socket) close_socket(value); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};

void set_timeout(Socket s)
{
#ifdef _WIN32
    DWORD timeout = 120000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
#else
    timeval timeout{120, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
#endif
}

void send_line(Socket s, const std::string& value)
{
    const std::string data = value + "\n";
    std::size_t offset = 0;
    while (offset < data.size()) {
#ifdef _WIN32
        int n = send(s, data.data() + offset, static_cast<int>(data.size() - offset), 0);
#else
        auto n = send(s, data.data() + offset, data.size() - offset, MSG_NOSIGNAL);
#endif
        if (n <= 0) throw std::runtime_error("Pairing connection closed while sending");
        offset += static_cast<std::size_t>(n);
    }
}

std::string receive_line(Socket s)
{
    std::string out;
    while (out.size() < 512) {
        char c{};
        const int n = recv(s, &c, 1, 0);
        if (n <= 0) throw std::runtime_error("Pairing connection closed or timed out");
        if (c == '\n') return out;
        if (c != '\r') out.push_back(c);
    }
    throw std::runtime_error("Pairing message exceeded size limit");
}

std::vector<std::string> split(const std::string& line)
{
    std::vector<std::string> parts;
    std::stringstream stream(line);
    std::string part;
    while (std::getline(stream, part, '|')) parts.push_back(part);
    return parts;
}

std::string hex(const std::vector<std::uint8_t>& bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (auto b : bytes) { out.push_back(digits[b >> 4]); out.push_back(digits[b & 15]); }
    return out;
}

std::vector<std::uint8_t> unhex(const std::string& text, std::size_t expected)
{
    if (text.size() != expected * 2) throw std::runtime_error("Pairing field has invalid hex length");
    auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    std::vector<std::uint8_t> out(expected);
    for (std::size_t i=0; i<expected; ++i) {
        int a=digit(text[2*i]), b=digit(text[2*i+1]);
        if (a<0 || b<0) throw std::runtime_error("Pairing field contains invalid hex");
        out[i]=static_cast<std::uint8_t>((a<<4)|b);
    }
    return out;
}

std::vector<std::uint8_t> random_nonce()
{
    std::vector<std::uint8_t> bytes(32);
#ifdef _WIN32
    if (BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        throw std::runtime_error("Could not generate pairing nonce");
#else
    std::size_t done=0;
    while (done<bytes.size()) {
        auto n=getrandom(bytes.data()+done, bytes.size()-done, 0);
        if (n<0) { if (errno==EINTR) continue; throw std::runtime_error("Could not generate pairing nonce"); }
        done += static_cast<std::size_t>(n);
    }
#endif
    return bytes;
}

std::string fingerprint(const std::string& public_key_hex)
{
    const auto key=unhex(public_key_hex,65);
    std::array<std::uint8_t,32> digest{};
#ifdef _WIN32
    BCRYPT_ALG_HANDLE alg{}; BCRYPT_HASH_HANDLE hash{};
    if (BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)
        throw std::runtime_error("Could not open SHA-256");
    NTSTATUS st=BCryptCreateHash(alg,&hash,nullptr,0,nullptr,0,0);
    if (st>=0) st=BCryptHashData(hash,const_cast<PUCHAR>(key.data()),static_cast<ULONG>(key.size()),0);
    if (st>=0) st=BCryptFinishHash(hash,digest.data(),32,0);
    if (hash) BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg,0);
    if (st<0) throw std::runtime_error("Could not fingerprint peer public key");
#else
    unsigned int n=0;
    if (EVP_Digest(key.data(),key.size(),digest.data(),&n,EVP_sha256(),nullptr)<=0 || n!=32)
        throw std::runtime_error("Could not fingerprint peer public key");
#endif
    return hex(std::vector<std::uint8_t>(digest.begin(),digest.end()));
}

struct Hello { std::string id, key, nonce; };

Hello local_hello()
{
    auto identity=savlink::identity::load_or_create_identity();
    return {identity.device_id,identity.signing_public_key_hex,hex(random_nonce())};
}
std::string hello_line(const Hello& h) { return "HELLO|1|"+h.id+"|"+h.key+"|"+h.nonce; }
Hello parse_hello(const std::string& line)
{
    auto p=split(line);
    if (p.size()!=5 || p[0]!="HELLO" || p[1]!="1" || p[2].size()!=32 || p[3].size()!=130 || p[4].size()!=64)
        throw std::runtime_error("Peer sent an invalid pairing identity");
    (void)unhex(p[3],65); (void)unhex(p[4],32);
    return {p[2],p[3],p[4]};
}
std::string transcript(const Hello& server,const Hello& client)
{
    return "SAVLINK-PAIRING-TRANSCRIPT/1\nSERVER|"+server.id+"|"+server.key+"|"+server.nonce+
           "\nCLIENT|"+client.id+"|"+client.key+"|"+client.nonce+"\n";
}
bool approve(const char* role,const Hello& peer)
{
    const auto fp=fingerprint(peer.key);
    std::cout << "\nPairing request from "<<role<<" device\n";
    std::cout << "Device ID: "<<peer.id<<"\n";
    std::cout << "SHA-256 fingerprint: "<<fp<<"\n";
    std::cout << "Compare this fingerprint through a trusted channel if possible.\n";
    std::cout << "Approve and trust this device? Type YES: ";
    std::string answer;
    std::getline(std::cin,answer);
    return answer=="YES";
}
void save_peer(const Hello& peer)
{
    savlink::trust::trust_peer(peer.id, fingerprint(peer.key), peer.key,
                               "peer-" + peer.id.substr(0, 8));
}
void send_decision(Socket s,bool yes) { send_line(s,yes?"APPROVE|YES":"APPROVE|NO"); }
bool receive_decision(Socket s)
{
    auto p=split(receive_line(s));
    if (p.size()!=2 || p[0]!="APPROVE") throw std::runtime_error("Invalid pairing approval response");
    return p[1]=="YES";
}
void verify_peer_signature(const Hello& peer,const std::string& text,const std::string& signature)
{
    auto bytes=std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()),text.size());
    auto sig=unhex(signature,64);
    if (!savlink::identity::verify_signature(peer.key,bytes,sig))
        throw std::runtime_error("Peer failed cryptographic proof of private-key ownership");
}
std::string sign_local(const std::string& text)
{
    auto bytes=std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()),text.size());
    return hex(savlink::identity::sign_challenge(bytes));
}

void server_session(Socket s)
{
    set_timeout(s);
    const Hello server=local_hello();
    send_line(s,hello_line(server));
    const Hello client=parse_hello(receive_line(s));
    if (client.id==server.id) throw std::runtime_error("Cannot pair a device with itself");
    const auto data=transcript(server,client);
    const auto client_sig=split(receive_line(s));
    if (client_sig.size()!=2 || client_sig[0]!="SIGNATURE") throw std::runtime_error("Missing client signature");
    verify_peer_signature(client,data,client_sig[1]);
    send_line(s,"SIGNATURE|"+sign_local(data));
    std::cout<<"Peer identity proof verified.\n";
    const bool local_ok=approve("remote",client);
    send_decision(s,local_ok);
    const bool remote_ok=receive_decision(s);
    if (!local_ok || !remote_ok) {
        send_line(s,"RESULT|REJECTED");
        throw std::runtime_error("Pairing was rejected; no trust record was saved");
    }
    save_peer(client);
    send_line(s,"RESULT|PAIRED");
    std::cout<<"Pairing completed. Device saved as trusted.\n";
}
void client_session(Socket s)
{
    set_timeout(s);
    const Hello server=parse_hello(receive_line(s));
    const Hello client=local_hello();
    if (client.id==server.id) throw std::runtime_error("Cannot pair a device with itself");
    send_line(s,hello_line(client));
    const auto data=transcript(server,client);
    send_line(s,"SIGNATURE|"+sign_local(data));
    const auto server_sig=split(receive_line(s));
    if (server_sig.size()!=2 || server_sig[0]!="SIGNATURE") throw std::runtime_error("Missing server signature");
    verify_peer_signature(server,data,server_sig[1]);
    std::cout<<"Peer identity proof verified.\n";
    const bool server_ok=receive_decision(s);
    const bool local_ok=approve("server",server);
    send_decision(s,local_ok);
    const auto result=split(receive_line(s));
    if (!server_ok || !local_ok || result.size()!=2 || result[0]!="RESULT" || result[1]!="PAIRED")
        throw std::runtime_error("Pairing was rejected; no trust record was saved");
    save_peer(server);
    std::cout<<"Pairing completed. Device saved as trusted.\n";
}

sockaddr_in loopback(std::uint16_t port)
{
    sockaddr_in a{}; a.sin_family=AF_INET; a.sin_port=htons(port);
    a.sin_addr.s_addr=htonl(INADDR_LOOPBACK); return a;
}
}

namespace savlink::pairing
{
    void run_pair_listener(std::uint16_t port, bool allow_lan)
    {
        Runtime runtime;
        Handle listener{::socket(AF_INET,SOCK_STREAM,IPPROTO_TCP)};
        int reuse=1;
        setsockopt(listener.value,SOL_SOCKET,SO_REUSEADDR,reinterpret_cast<const char*>(&reuse),sizeof(reuse));
        auto address=loopback(port);
        if (allow_lan) address.sin_addr.s_addr=htonl(INADDR_ANY);
        if (bind(listener.value,reinterpret_cast<const sockaddr*>(&address),sizeof(address))!=0 ||
            listen(listener.value,1)!=0)
            throw std::runtime_error("Could not start pairing listener on the requested interface");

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
                    std::cerr << "SavLink pairing discovery announcer stopped: " << error.what() << "\n";
                }
            });
        }

        std::cout<<"SavLink pairing listener waiting on "
                 <<(allow_lan ? "all network interfaces" : "127.0.0.1")
                 <<":"<<port<<(allow_lan ? " (LAN mode; explicit pairing approval required)\n" : " (loopback only)\n");
        sockaddr_in peer{};
#ifdef _WIN32
        int length=sizeof(peer);
#else
        socklen_t length=sizeof(peer);
#endif
        Handle connection{accept(listener.value,reinterpret_cast<sockaddr*>(&peer),&length)};
        server_session(connection.value);
    }

    void run_pair_client(std::string_view host,std::uint16_t port,bool allow_remote)
    {
        Runtime runtime;
        addrinfo hints{}; hints.ai_family=AF_INET; hints.ai_socktype=SOCK_STREAM;
        addrinfo* list=nullptr;
        const std::string host_text(host), service=std::to_string(port);
        if (getaddrinfo(host_text.c_str(),service.c_str(),&hints,&list)!=0)
            throw std::runtime_error("Could not resolve pairing host");
        Handle connection;
        bool connected=false;
        for (auto* p=list;p;p=p->ai_next) {
            auto* address=reinterpret_cast<sockaddr_in*>(p->ai_addr);
            if (!allow_remote && (ntohl(address->sin_addr.s_addr)>>24)!=127) continue;
            Socket s=::socket(p->ai_family,p->ai_socktype,p->ai_protocol);
            if (s==bad_socket) continue;
            if (::connect(s,p->ai_addr,static_cast<int>(p->ai_addrlen))==0) {
                connection.value=s; connected=true; break;
            }
            close_socket(s);
        }
        freeaddrinfo(list);
        if (!connected) throw std::runtime_error(allow_remote ? "Could not connect to pairing listener" : "Pairing client only permits loopback hosts unless LAN mode is explicitly enabled");
        client_session(connection.value);
    }
}
