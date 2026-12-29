#include "savlink/filesystem_protocol.hpp"
#include "savlink/protocol.hpp"

#include <limits>
#include <stdexcept>
#include <string_view>

namespace
{
    using Bytes = std::vector<std::uint8_t>;

    class Writer
    {
    public:
        void u8(std::uint8_t v) { data.push_back(v); }
        void u16(std::uint16_t v) { u8(static_cast<std::uint8_t>(v >> 8)); u8(static_cast<std::uint8_t>(v)); }
        void u32(std::uint32_t v) { for (int s=24;s>=0;s-=8) u8(static_cast<std::uint8_t>(v >> s)); }
        void u64(std::uint64_t v) { for (int s=56;s>=0;s-=8) u8(static_cast<std::uint8_t>(v >> s)); }
        void i64(std::int64_t v) { u64(static_cast<std::uint64_t>(v)); }
        void raw(const Bytes& b) { data.insert(data.end(), b.begin(), b.end()); }
        void string(const std::string& s)
        {
            if (s.size() > savlink::fsproto::max_path_bytes || s.find('\0') != std::string::npos)
                throw std::invalid_argument("Invalid or oversized UTF-8 string field");
            u16(static_cast<std::uint16_t>(s.size()));
            data.insert(data.end(), s.begin(), s.end());
        }
        void finish() const
        {
            if (data.size() > savlink::protocol::max_payload_size)
                throw std::length_error("Filesystem payload exceeds protocol frame limit");
        }
        Bytes data;
    };

    class Reader
    {
    public:
        explicit Reader(const Bytes& b) : data(b) {
            if (b.size() > savlink::protocol::max_payload_size)
                throw std::length_error("Filesystem payload exceeds protocol frame limit");
        }
        std::uint8_t u8() { need(1); return data[pos++]; }
        std::uint16_t u16() { return static_cast<std::uint16_t>((u8()<<8) | u8()); }
        std::uint32_t u32() { std::uint32_t v=0; for(int i=0;i<4;++i) v=(v<<8)|u8(); return v; }
        std::uint64_t u64() { std::uint64_t v=0; for(int i=0;i<8;++i) v=(v<<8)|u8(); return v; }
        std::int64_t i64() { return static_cast<std::int64_t>(u64()); }
        std::string string(bool allow_empty = false)
        {
            const auto n = u16();
            if (n > savlink::fsproto::max_path_bytes || (!allow_empty && n == 0))
                throw std::runtime_error("Invalid filesystem path/string length");
            need(n);
            std::string s(data.begin()+static_cast<std::ptrdiff_t>(pos),
                          data.begin()+static_cast<std::ptrdiff_t>(pos+n));
            pos += n;
            if (s.find('\0') != std::string::npos)
                throw std::runtime_error("Filesystem string contains NUL");
            return s;
        }
        Bytes raw(std::size_t n)
        {
            need(n);
            Bytes b(data.begin()+static_cast<std::ptrdiff_t>(pos),
                    data.begin()+static_cast<std::ptrdiff_t>(pos+n));
            pos += n;
            return b;
        }
        void done() const { if (pos != data.size()) throw std::runtime_error("Filesystem payload has trailing bytes"); }
    private:
        void need(std::size_t n) const
        {
            if (n > data.size()-pos) throw std::runtime_error("Truncated filesystem payload");
        }
        const Bytes& data;
        std::size_t pos{};
    };

    void valid_handle(std::uint64_t h) { if (!h) throw std::invalid_argument("Handle zero is reserved"); }
    void valid_access(savlink::fsproto::AccessMode a)
    {
        if (a != savlink::fsproto::AccessMode::read &&
            a != savlink::fsproto::AccessMode::write &&
            a != savlink::fsproto::AccessMode::read_write)
            throw std::invalid_argument("Invalid filesystem access mode");
    }
    void valid_create(savlink::fsproto::CreateMode c)
    {
        if (static_cast<unsigned>(c) > 4) throw std::invalid_argument("Invalid create disposition");
    }
    void write_metadata(Writer& w, const savlink::fsproto::Metadata& m)
    {
        if (m.type != savlink::fsproto::EntryType::file &&
            m.type != savlink::fsproto::EntryType::directory)
            throw std::invalid_argument("Invalid filesystem entry type");
        w.u8(static_cast<std::uint8_t>(m.type)); w.u64(m.size);
        w.i64(m.modified_unix_ns); w.u32(m.attributes);
    }
    savlink::fsproto::Metadata read_metadata(Reader& r)
    {
        savlink::fsproto::Metadata m;
        const auto t = r.u8();
        if (t > 1) throw std::runtime_error("Invalid filesystem metadata type");
        m.type = static_cast<savlink::fsproto::EntryType>(t);
        m.size = r.u64(); m.modified_unix_ns = r.i64(); m.attributes = r.u32();
        return m;
    }
}

namespace savlink::fsproto
{
    std::vector<std::uint8_t> encode_path(const PathRequest& p)
    {
        Writer w; w.string(p.path); w.finish(); return w.data;
    }
    PathRequest decode_path(const std::vector<std::uint8_t>& b)
    {
        Reader r(b); PathRequest p{r.string(true)}; r.done(); return p;
    }
    std::vector<std::uint8_t> encode_open(const OpenRequest& p)
    {
        valid_access(p.access); valid_create(p.create);
        Writer w; w.string(p.path); w.u8(static_cast<std::uint8_t>(p.access));
        w.u8(static_cast<std::uint8_t>(p.create)); w.finish(); return w.data;
    }
    OpenRequest decode_open(const std::vector<std::uint8_t>& b)
    {
        Reader r(b); OpenRequest p; p.path=r.string(); p.access=static_cast<AccessMode>(r.u8());
        p.create=static_cast<CreateMode>(r.u8()); r.done(); valid_access(p.access); valid_create(p.create); return p;
    }
    std::vector<std::uint8_t> encode_handle(const HandleRequest& p)
    {
        valid_handle(p.handle); Writer w; w.u64(p.handle); return w.data;
    }
    HandleRequest decode_handle(const std::vector<std::uint8_t>& b)
    {
        Reader r(b); HandleRequest p{r.u64()}; r.done(); valid_handle(p.handle); return p;
    }
    std::vector<std::uint8_t> encode_read(const ReadRequest& p)
    {
        valid_handle(p.handle);
        if (p.length > max_read_chunk) throw std::length_error("READ chunk exceeds 4 MiB");
        Writer w; w.u64(p.handle); w.u64(p.offset); w.u32(p.length); return w.data;
    }
    ReadRequest decode_read(const std::vector<std::uint8_t>& b)
    {
        Reader r(b); ReadRequest p{r.u64(),r.u64(),r.u32()}; r.done();
        valid_handle(p.handle); if(p.length>max_read_chunk) throw std::length_error("READ chunk exceeds 4 MiB"); return p;
    }
    std::vector<std::uint8_t> encode_write(const WriteRequest& p)
    {
        valid_handle(p.handle);
        if (p.bytes.size() > max_write_chunk) throw std::length_error("WRITE chunk exceeds 1 MiB");
        Writer w; w.u64(p.handle); w.u64(p.offset); w.u32(static_cast<std::uint32_t>(p.bytes.size()));
        w.raw(p.bytes); w.finish(); return w.data;
    }
    WriteRequest decode_write(const std::vector<std::uint8_t>& b)
    {
        Reader r(b); WriteRequest p; p.handle=r.u64(); p.offset=r.u64(); const auto n=r.u32();
        if(n>max_write_chunk) throw std::length_error("WRITE chunk exceeds 1 MiB");
        p.bytes=r.raw(n); r.done(); valid_handle(p.handle); return p;
    }
    std::vector<std::uint8_t> encode_rename(const RenameRequest& p)
    {
        Writer w; w.string(p.source); w.string(p.destination); w.u8(p.replace_existing?1:0); w.finish(); return w.data;
    }
    RenameRequest decode_rename(const std::vector<std::uint8_t>& b)
    {
        Reader r(b); RenameRequest p; p.source=r.string(); p.destination=r.string();
        const auto flag=r.u8(); if(flag>1) throw std::runtime_error("Invalid rename flag");
        p.replace_existing=flag!=0; r.done(); return p;
    }
    std::vector<std::uint8_t> encode_remove(const RemoveRequest& p)
    {
        Writer w; w.string(p.path); w.u8(p.recursive?1:0); return w.data;
    }
    RemoveRequest decode_remove(const std::vector<std::uint8_t>& b)
    {
        Reader r(b); RemoveRequest p; p.path=r.string(); const auto flag=r.u8();
        if(flag>1) throw std::runtime_error("Invalid remove flag");
        p.recursive=flag!=0; r.done(); return p;
    }
    std::vector<std::uint8_t> encode_lock(const LockRequest& p)
    {
        valid_handle(p.handle); if(!p.length) throw std::invalid_argument("Lock length must be nonzero");
        Writer w; w.u64(p.handle); w.u64(p.offset); w.u64(p.length); w.u8(p.exclusive?1:0); return w.data;
    }
    LockRequest decode_lock(const std::vector<std::uint8_t>& b)
    {
        Reader r(b); LockRequest p{r.u64(),r.u64(),r.u64(),false}; const auto f=r.u8();
        if (f > 1)
            throw std::runtime_error("Invalid lock mode");
        p.exclusive = f != 0;
        r.done();
        valid_handle(p.handle);
        if (!p.length)
            throw std::invalid_argument("Lock length must be nonzero");
        return p;
    }
    std::vector<std::uint8_t> encode_metadata(const Metadata& m)
    {
        Writer w; write_metadata(w,m); return w.data;
    }
    Metadata decode_metadata(const std::vector<std::uint8_t>& b)
    {
        Reader r(b); auto m=read_metadata(r); r.done(); return m;
    }
    std::vector<std::uint8_t> encode_listing(const std::vector<DirectoryEntry>& entries)
    {
        if(entries.size()>10000) throw std::length_error("Directory listing exceeds 10000 entries");
        Writer w; w.u32(static_cast<std::uint32_t>(entries.size()));
        for(const auto& e:entries) { w.string(e.name); write_metadata(w,e.metadata); }
        w.finish(); return w.data;
    }
    std::vector<DirectoryEntry> decode_listing(const std::vector<std::uint8_t>& b)
    {
        Reader r(b); const auto count=r.u32(); if(count>10000) throw std::length_error("Directory listing exceeds 10000 entries");
        std::vector<DirectoryEntry> out; out.reserve(count);
        for(std::uint32_t i=0;i<count;++i) { DirectoryEntry e; e.name=r.string(); e.metadata=read_metadata(r); out.push_back(std::move(e)); }
        r.done(); return out;
    }
    std::vector<std::uint8_t> encode_error(const Error& e)
    {
        if(static_cast<unsigned>(e.code)<1 || static_cast<unsigned>(e.code)>12)
            throw std::invalid_argument("Invalid filesystem error code");
        Writer w; w.u16(static_cast<std::uint16_t>(e.code));
        if(e.message.size()>1024) throw std::length_error("Filesystem error message too long");
        w.u16(static_cast<std::uint16_t>(e.message.size()));
        if(e.message.find('\0')!=std::string::npos) throw std::invalid_argument("Error message contains NUL");
        w.data.insert(w.data.end(),e.message.begin(),e.message.end()); return w.data;
    }
    Error decode_error(const std::vector<std::uint8_t>& b)
    {
        Reader r(b); Error e; const auto c=r.u16(); if(c<1||c>12) throw std::runtime_error("Invalid filesystem error code");
        e.code=static_cast<ErrorCode>(c); const auto n=r.u16(); if(n>1024) throw std::length_error("Filesystem error message too long");
        auto bytes=r.raw(n); e.message.assign(bytes.begin(),bytes.end());
        if(e.message.find('\0')!=std::string::npos) throw std::runtime_error("Error message contains NUL");
        r.done(); return e;
    }
}
