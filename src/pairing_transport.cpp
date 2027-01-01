#include "savlink/pairing_transport.hpp"
#include "savlink/device_identity.hpp"
#include "savlink/device_signing.hpp"
#include "savlink/trusted_peers.hpp"
#include "savlink/network_discovery.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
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
// Pairing uses a separate file from filesystem transport events. A named
// mutex serializes writes from the desktop's concurrent node child processes.
void pairing_diagnostic_log(const std::string& message) noexcept
{
    static std::mutex log_mutex;
    try
    {
        std::lock_guard lock(log_mutex);
#ifdef _WIN32
        HANDLE cross_process_mutex = CreateMutexW(nullptr, FALSE, L"Local\\SavLink.PairingLog.Lock");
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
#endif
        std::filesystem::path log_directory;
#ifdef _WIN32
        if (const wchar_t* home = _wgetenv(L"SAVLINK_HOME"))
            log_directory = std::filesystem::path(home).parent_path() / L"Logs";
        else if (const wchar_t* local = _wgetenv(L"LOCALAPPDATA"))
            log_directory = std::filesystem::path(local) / L"SavLink" / L"Logs";
#else
        if (const char* home = std::getenv("SAVLINK_HOME"))
            log_directory = std::filesystem::path(home).parent_path() / "Logs";
        else if (const char* state = std::getenv("XDG_STATE_HOME"))
            log_directory = std::filesystem::path(state) / "savlink" / "Logs";
        else if (const char* home_dir = std::getenv("HOME"))
            log_directory = std::filesystem::path(home_dir) / ".local" / "state" / "savlink" / "Logs";
        else
            log_directory = std::filesystem::current_path() / ".savlink" / "Logs";
#endif
        std::filesystem::create_directories(log_directory);
        const auto log_path = log_directory / "pairing.log";
        std::error_code size_error;
        if (std::filesystem::file_size(log_path, size_error) > 5U * 1024U * 1024U && !size_error)
        {
            const auto previous = log_directory / "pairing.log.1";
            std::error_code ignored;
            std::filesystem::remove(previous, ignored);
            std::filesystem::rename(log_path, previous, ignored);
        }

        std::string timestamp;
#ifdef _WIN32
        SYSTEMTIME now{};
        GetLocalTime(&now);
        char formatted[40]{};
        std::snprintf(formatted, sizeof(formatted), "%04u-%02u-%02u %02u:%02u:%02u.%03u",
            now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond, now.wMilliseconds);
        timestamp = formatted;
#else
        const auto now = std::chrono::system_clock::now();
        const auto time = std::chrono::system_clock::to_time_t(now);
        const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
            now.time_since_epoch()).count() % 1000;
        std::tm local_time{};
        localtime_r(&time, &local_time);
        std::ostringstream formatted;
        formatted << std::put_time(&local_time, "%Y-%m-%d %H:%M:%S")
                  << '.' << std::setw(3) << std::setfill('0') << milliseconds;
        timestamp = formatted.str();
#endif
        std::ofstream output(log_path, std::ios::binary | std::ios::app);
        if (output)
            output << timestamp << " [pid="
#ifdef _WIN32
                   << GetCurrentProcessId()
#else
                   << static_cast<unsigned long long>(::getpid())
#endif
                   << "] " << message << "\r\n";
    }
    catch (...) { /* Pairing diagnostics must never interrupt pairing. */ }
}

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

std::string sha256_hex(const std::vector<std::uint8_t>& key)
{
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

std::string fingerprint(const std::string& public_key_hex) { return sha256_hex(unhex(public_key_hex,65)); }
std::string sha256_text(const std::string& text) { return sha256_hex({text.begin(),text.end()}); }

// Protocol 2: the listener commits to its nonce before seeing the other one, so
// nobody in the middle can steer both screens to the same 6-digit code.
struct Hello { std::string id, key, nonce, name; };

std::string clean_name(std::string value)
{
    for (char& c : value) if (c == '|' || static_cast<unsigned char>(c) < 32) c = ' ';
    if (value.size() > 48) value.resize(48);
    return value.empty() ? "Computer" : value;
}

std::string computer_name()
{
#ifdef _WIN32
    wchar_t wide[256]{};
    DWORD size = 256;
    if (GetComputerNameExW(ComputerNamePhysicalDnsHostname, wide, &size)) {
        char utf8[768]{};
        if (WideCharToMultiByte(CP_UTF8, 0, wide, -1, utf8, sizeof(utf8), nullptr, nullptr) > 0)
            return clean_name(utf8);
    }
    return "Computer";
#else
    char buffer[256]{};
    return gethostname(buffer, sizeof(buffer) - 1) == 0 ? clean_name(buffer) : "Computer";
#endif
}

Hello local_hello()
{
    auto identity=savlink::identity::load_or_create_identity();
    return {identity.device_id,identity.signing_public_key_hex,hex(random_nonce()),computer_name()};
}
// third = nonce commitment (listener) or nonce (connecting side)
std::string hello_line(const Hello& h,const std::string& third) { return "HELLO|2|"+h.id+"|"+h.key+"|"+third+"|"+h.name; }
Hello parse_hello(const std::string& line)
{
    auto p=split(line);
    if (p.size()!=6 || p[0]!="HELLO" || p[1]!="2" || p[2].size()!=32 || p[3].size()!=130 || p[4].size()!=64 || p[5].size()>48)
        throw std::runtime_error("The other device uses a different SavLink version. Update both and try again.");
    (void)unhex(p[3],65); (void)unhex(p[4],32);
    return {p[2],p[3],p[4],clean_name(p[5])};
}
std::string transcript(const Hello& server,const Hello& client)
{
    return "SAVLINK-PAIRING-TRANSCRIPT/2\nSERVER|"+server.id+"|"+server.key+"|"+server.nonce+"|"+server.name+
           "\nCLIENT|"+client.id+"|"+client.key+"|"+client.nonce+"|"+client.name+"\n";
}
void show_code(const std::string& data)
{
    const auto value = std::stoul(sha256_text(data).substr(0,8), nullptr, 16) % 1000000UL;
    char code[8]{};
    std::snprintf(code, sizeof(code), "%06lu", static_cast<unsigned long>(value));
    std::cout << "\nPairing code: " << code << "\nCheck that both screens show this same code.\n";
}
bool approve(const char* role,const Hello& peer)
{
    const auto fp=fingerprint(peer.key);
    std::cout << "Pairing request from "<<peer.name<<" ("<<role<<" device)\n";
    std::cout << "Device ID: "<<peer.id<<"\n";
    std::cout << "SHA-256 fingerprint: "<<fp<<"\n";
    std::cout << "Approve and trust this device? Type YES: ";
    std::string answer;
    std::getline(std::cin,answer);
    return answer=="YES";
}
void save_peer(const Hello& peer)
{
    savlink::trust::trust_peer(peer.id, fingerprint(peer.key), peer.key,
                               peer.name);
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
    pairing_diagnostic_log("server pairing protocol started");
    set_timeout(s);
    const Hello server=local_hello();
    send_line(s,hello_line(server,sha256_text(server.nonce)));
    const Hello client=parse_hello(receive_line(s));
    if (client.id==server.id) throw std::runtime_error("Cannot pair a device with itself");
    send_line(s,"REVEAL|"+server.nonce);
    const auto data=transcript(server,client);
    const auto client_sig=split(receive_line(s));
    if (client_sig.size()!=2 || client_sig[0]!="SIGNATURE") throw std::runtime_error("Missing client signature");
    verify_peer_signature(client,data,client_sig[1]);
    pairing_diagnostic_log("server verified peer cryptographic identity proof");
    send_line(s,"SIGNATURE|"+sign_local(data));
    std::cout<<"Peer identity proof verified.\n";
    show_code(data);
    const bool local_ok=approve("remote",client);
    send_decision(s,local_ok);
    const bool remote_ok=receive_decision(s);
    pairing_diagnostic_log(std::string("server pairing approval decisions local=") +
        (local_ok ? "approved" : "rejected") + " remote=" +
        (remote_ok ? "approved" : "rejected"));
    if (!local_ok || !remote_ok) {
        send_line(s,"RESULT|REJECTED");
        pairing_diagnostic_log("server pairing rejected; no trust record saved");
        throw std::runtime_error("Pairing was rejected; no trust record was saved");
    }
    save_peer(client);
    send_line(s,"RESULT|PAIRED");
    pairing_diagnostic_log("server pairing completed and trusted peer record saved");
    std::cout<<"Pairing completed. Device saved as trusted.\n";
}
void client_session(Socket s)
{
    pairing_diagnostic_log("client pairing protocol started");
    set_timeout(s);
    Hello server=parse_hello(receive_line(s));
    const std::string commitment=server.nonce;
    const Hello client=local_hello();
    if (client.id==server.id) throw std::runtime_error("Cannot pair a device with itself");
    send_line(s,hello_line(client,client.nonce));
    const auto reveal=split(receive_line(s));
    if (reveal.size()!=2 || reveal[0]!="REVEAL" || sha256_text(reveal[1])!=commitment)
        throw std::runtime_error("Pairing check failed; nothing was trusted");
    server.nonce=reveal[1];
    const auto data=transcript(server,client);
    send_line(s,"SIGNATURE|"+sign_local(data));
    const auto server_sig=split(receive_line(s));
    if (server_sig.size()!=2 || server_sig[0]!="SIGNATURE") throw std::runtime_error("Missing server signature");
    verify_peer_signature(server,data,server_sig[1]);
    pairing_diagnostic_log("client verified peer cryptographic identity proof");
    std::cout<<"Peer identity proof verified.\n";
    show_code(data);
    const bool local_ok=approve("server",server);
    send_decision(s,local_ok);
    const bool server_ok=receive_decision(s);
    pairing_diagnostic_log(std::string("client pairing approval decisions remote=") +
        (server_ok ? "approved" : "rejected") + " local=" +
        (local_ok ? "approved" : "rejected"));
    const auto result=split(receive_line(s));
    if (!server_ok || !local_ok || result.size()!=2 || result[0]!="RESULT" || result[1]!="PAIRED") {
        pairing_diagnostic_log("client pairing rejected; no trust record saved");
        throw std::runtime_error("Pairing was rejected; no trust record was saved");
    }
    save_peer(server);
    pairing_diagnostic_log("client pairing completed and trusted peer record saved");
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

        pairing_diagnostic_log(std::string("pairing listener started port=") +
            std::to_string(port) + " scope=" + (allow_lan ? "LAN" : "loopback"));
        std::cout<<"SavLink pairing listener waiting on "
                 <<(allow_lan ? "all network interfaces" : "127.0.0.1")
                 <<":"<<port<<(allow_lan ? " (LAN mode; explicit pairing approval required)\n" : " (loopback only)\n")
                 << std::flush;
        sockaddr_in peer{};
#ifdef _WIN32
        int length=sizeof(peer);
#else
        socklen_t length=sizeof(peer);
#endif
        Handle connection{accept(listener.value,reinterpret_cast<sockaddr*>(&peer),&length)};
        char peer_ip[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &peer.sin_addr, peer_ip, sizeof(peer_ip));
        pairing_diagnostic_log(std::string("pairing listener accepted peer=") +
            (peer_ip[0] ? peer_ip : "unknown") + ":" + std::to_string(ntohs(peer.sin_port)));
        try { server_session(connection.value); }
        catch (const std::exception& error) {
            pairing_diagnostic_log(std::string("server pairing failed: ") + error.what());
            throw;
        }
        catch (...) {
            pairing_diagnostic_log("server pairing failed with an unknown exception");
            throw;
        }
    }

    void run_pair_client(std::string_view host,std::uint16_t port,bool allow_remote)
    {
        Runtime runtime;
        addrinfo hints{}; hints.ai_family=AF_INET; hints.ai_socktype=SOCK_STREAM;
        addrinfo* list=nullptr;
        const std::string host_text(host), service=std::to_string(port);
        pairing_diagnostic_log("pairing client connect attempt host=" + host_text + ":" + service);
        if (getaddrinfo(host_text.c_str(),service.c_str(),&hints,&list)!=0) {
            pairing_diagnostic_log("pairing client could not resolve host=" + host_text);
            throw std::runtime_error("Could not resolve pairing host");
        }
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
        if (!connected) {
            pairing_diagnostic_log("pairing client TCP connection failed host=" + host_text + ":" + service);
            throw std::runtime_error(allow_remote ? "Could not connect to pairing listener" : "Pairing client only permits loopback hosts unless LAN mode is explicitly enabled");
        }
        pairing_diagnostic_log("pairing client TCP connected host=" + host_text + ":" + service);
        try { client_session(connection.value); }
        catch (const std::exception& error) {
            pairing_diagnostic_log(std::string("client pairing failed: ") + error.what());
            throw;
        }
        catch (...) {
            pairing_diagnostic_log("client pairing failed with an unknown exception");
            throw;
        }
    }
}
