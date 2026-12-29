#include "savlink/filesystem_protocol.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace
{
    void require(bool v, const char* m) { if (!v) throw std::runtime_error(m); }
    template<class F> void rejects(F&& f, const char* m)
    {
        bool rejected=false; try { f(); } catch(const std::exception&) { rejected=true; }
        require(rejected,m);
    }
}

int main()
{
    using namespace savlink::fsproto;
    try {
        OpenRequest open{"folder/report.bin", AccessMode::read_write, CreateMode::open_or_create};
        const auto open2=decode_open(encode_open(open));
        require(open2.path==open.path && open2.access==open.access && open2.create==open.create,"OPEN round trip");

        ReadRequest read{42, 987654321, 65536};
        const auto read2=decode_read(encode_read(read));
        require(read2.handle==42 && read2.offset==read.offset && read2.length==read.length,"READ round trip");
        const ReadRequest maximum_read{42, 0, max_read_chunk};
        require(decode_read(encode_read(maximum_read)).length == max_read_chunk,
            "maximum 4 MiB READ should round trip");

        WriteRequest write{42, 12, {0,1,2,127,128,255}};
        const auto write2=decode_write(encode_write(write));
        require(write2.handle==42 && write2.offset==12 && write2.bytes==write.bytes,"WRITE round trip");

        RenameRequest rename{"old/name.txt","new/name.txt",true};
        const auto rename2=decode_rename(encode_rename(rename));
        require(rename2.source==rename.source && rename2.destination==rename.destination && rename2.replace_existing,"RENAME round trip");

        RemoveRequest remove{"empty-folder",false};
        require(decode_remove(encode_remove(remove)).path==remove.path,"REMOVE round trip");

        LockRequest lock{9,100,500,true};
        const auto lock2=decode_lock(encode_lock(lock));
        require(lock2.handle==9 && lock2.offset==100 && lock2.length==500 && lock2.exclusive,"LOCK round trip");

        Metadata meta{EntryType::file,123456,987654321,7};
        require(decode_metadata(encode_metadata(meta)).size==meta.size,"STAT metadata round trip");

        std::vector<DirectoryEntry> entries{{"a.txt",meta},{"docs",Metadata{EntryType::directory,0,0,1}}};
        const auto entries2=decode_listing(encode_listing(entries));
        require(entries2.size()==2 && entries2[0].name=="a.txt" && entries2[1].metadata.type==EntryType::directory,"LIST round trip");

        Error error{ErrorCode::access_denied,"permission denied"};
        const auto error2=decode_error(encode_error(error));
        require(error2.code==error.code && error2.message==error.message,"ERROR round trip");

        rejects([]{ (void)encode_read(ReadRequest{1,0,max_read_chunk+1}); },"oversized READ accepted");
        rejects([]{ (void)decode_handle({0,0,0,0,0,0,0,0}); },"zero handle accepted");
        rejects([]{ (void)decode_path({0,3,'a',0,'b'}); },"NUL path accepted");
        rejects([]{ (void)decode_open({0,1,'x',9,0}); },"invalid access mode accepted");
        rejects([]{ (void)decode_remove({0,1,'x',2}); },"invalid boolean accepted");
        rejects([]{ (void)decode_path({0,1,'x',0}); },"trailing payload bytes accepted");

        std::cout << "Filesystem payload round trips: PASS\n";
        std::cout << "Bounded I/O chunks and handle validation: PASS\n";
        std::cout << "Malformed fields and trailing-byte rejection: PASS\n";
        std::cout << "Metadata, listing, rename, remove, lock and error schemas: PASS\n";
        return 0;
    } catch(const std::exception& e) {
        std::cerr << "Filesystem protocol test failed: " << e.what() << '\n';
        return 1;
    }
}
