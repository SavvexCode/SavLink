#include "savlink/device_identity.hpp"
#include "savlink/device_signing.hpp"
#include "savlink/session_auth.hpp"
#include "savlink/trusted_peers.hpp"
#include "savlink/pairing_transport.hpp"
#include "savlink/protocol.hpp"
#include "savlink/filesystem_protocol.hpp"
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
namespace {
using B=std::vector<std::uint8_t>;
constexpr char label[]="EXPERIMENTAL-SAVLINK-SESSION-AUTH-v1";
struct FD{int n{-1};FD()=default;FD(const FD&)=delete;FD&operator=(const FD&)=delete;FD(FD&&o)noexcept:n(o.n){o.n=-1;}FD&operator=(FD&&o)noexcept{if(this!=&o){if(n>=0)::close(n);n=o.n;o.n=-1;}return *this;}~FD(){if(n>=0)::close(n);}};
using Ctx=std::unique_ptr<SSL_CTX,decltype(&SSL_CTX_free)>;
using Ssl=std::unique_ptr<SSL,decltype(&SSL_free)>;
void ck(bool v,const char*w){if(!v){auto e=ERR_get_error();char b[256]{};if(e)ERR_error_string_n(e,b,sizeof(b));throw std::runtime_error(std::string(w)+(e?std::string(": ")+b:""));}}
void rd(SSL*s,std::uint8_t*p,std::size_t n){std::size_t d=0;while(d<n){std::size_t x=0;ck(SSL_read_ex(s,p+d,n-d,&x)==1&&x,"TLS read");d+=x;}}
void wr(SSL*s,const B&b){std::size_t d=0;while(d<b.size()){std::size_t x=0;ck(SSL_write_ex(s,b.data()+d,b.size()-d,&x)==1&&x,"TLS write");d+=x;}}
void p16(B&b,std::uint16_t v){b.push_back(v>>8);b.push_back(v);}
void p32(B&b,std::uint32_t v){for(int s=24;s>=0;s-=8)b.push_back(v>>s);}
void p64(B&b,std::uint64_t v){for(int s=56;s>=0;s-=8)b.push_back(v>>s);}
std::uint16_t g16(const B&b,std::size_t p){return(std::uint16_t(b[p])<<8)|b[p+1];}
std::uint32_t g32(const B&b,std::size_t p){std::uint32_t v=0;for(int i=0;i<4;i++)v=(v<<8)|b[p+i];return v;}
std::uint64_t g64(const B&b,std::size_t p){std::uint64_t v=0;for(int i=0;i<8;i++)v=(v<<8)|b[p+i];return v;}
FD connect_ip(const char*h,int port){addrinfo a{};a.ai_family=AF_INET;a.ai_socktype=SOCK_STREAM;addrinfo*l=nullptr;auto ps=std::to_string(port);if(getaddrinfo(h,ps.c_str(),&a,&l))throw std::runtime_error("Cannot resolve Windows IP");FD f;for(auto*p=l;p;p=p->ai_next){int n=socket(p->ai_family,p->ai_socktype,p->ai_protocol);if(n<0)continue;if(connect(n,p->ai_addr,p->ai_addrlen)==0){f.n=n;break;}close(n);}freeaddrinfo(l);if(f.n<0)throw std::runtime_error("Cannot connect to Windows peer");return f;}
struct Session{
 FD fd;Ctx ctx{nullptr,SSL_CTX_free};Ssl ssl{nullptr,SSL_free};std::uint64_t seq{1};
 Session(const char*h,int port):fd(connect_ip(h,port)){
  ctx.reset(SSL_CTX_new(TLS_client_method()));ck(bool(ctx),"TLS context");
  ck(SSL_CTX_set_min_proto_version(ctx.get(),TLS1_3_VERSION)==1&&SSL_CTX_set_max_proto_version(ctx.get(),TLS1_3_VERSION)==1,"TLS 1.3");
  SSL_CTX_set_verify(ctx.get(),SSL_VERIFY_NONE,nullptr);ssl.reset(SSL_new(ctx.get()));ck(bool(ssl),"TLS object");
  ck(SSL_set_fd(ssl.get(),fd.n)==1&&SSL_connect(ssl.get())==1,"TLS handshake");ck(SSL_version(ssl.get())==TLS1_3_VERSION,"TLS 1.3 required");auth();
  std::cout<<"TLS 1.3 connected; pinned SavLink identity verified.\n";
 }
 void auth(){
  auto me=savlink::identity::load_or_create_identity();B cn(32),sn(32);ck(RAND_bytes(cn.data(),32)==1,"nonce");
  B hello;p16(hello,me.device_id.size());hello.insert(hello.end(),me.device_id.begin(),me.device_id.end());hello.insert(hello.end(),cn.begin(),cn.end());wr(ssl.get(),hello);
  std::array<std::uint8_t,2> hh{};rd(ssl.get(),hh.data(),2);auto n=(std::size_t(hh[0])<<8)|hh[1];if(!n||n>128)throw std::runtime_error("Bad server identity");
  B remote(n+32);rd(ssl.get(),remote.data(),remote.size());std::string sid(remote.begin(),remote.begin()+n);std::copy(remote.begin()+n,remote.end(),sn.begin());
  if(sid==me.device_id)throw std::runtime_error("Self connection refused");
  B exp(32);ck(SSL_export_keying_material(ssl.get(),exp.data(),32,label,sizeof(label)-1,nullptr,0,0)==1,"TLS exporter");
  auto tr=savlink::session::build_auth_transcript(me.device_id,sid,exp,cn,sn);auto sig=savlink::identity::sign_challenge(tr);
  B blob;p32(blob,sig.size());blob.insert(blob.end(),sig.begin(),sig.end());wr(ssl.get(),blob);
  std::array<std::uint8_t,4> bh{};rd(ssl.get(),bh.data(),4);if(g32(B(bh.begin(),bh.end()),0)!=64)throw std::runtime_error("Bad server signature length");
  B ss(64);rd(ssl.get(),ss.data(),64);auto peers=savlink::trust::list_trusted_peers();
  auto it=std::find_if(peers.begin(),peers.end(),[&](const auto&p){return p.device_id==sid;});
  if(it==peers.end()||it->public_key_hex.empty())throw std::runtime_error("Windows device not paired. Run --pair first.");
  if(!savlink::identity::verify_signature(it->public_key_hex,tr,ss))throw std::runtime_error("Windows identity signature failed");
 }
 savlink::protocol::Frame req(savlink::protocol::Opcode op,const B&payload={}){
  savlink::protocol::Frame f;f.opcode=op;f.request_id=seq++;f.payload=payload;wr(ssl.get(),savlink::protocol::encode_frame(f));
  std::array<std::uint8_t,24> h{};rd(ssl.get(),h.data(),24);if(h[0]!='S'||h[1]!='V'||h[2]!='L'||h[3]!='K')throw std::runtime_error("Bad frame");
  B hb(h.begin(),h.end());auto len=g32(hb,20);if(len>4U*1024U*1024U)throw std::runtime_error("Oversized frame");
  B all(h.begin(),h.end());all.resize(24+len);if(len)rd(ssl.get(),all.data()+24,len);
  auto r=savlink::protocol::decode_frame(all);if(r.request_id!=f.request_id||r.flags!=savlink::protocol::response_flag)throw std::runtime_error("Response mismatch");
  if(r.opcode==savlink::protocol::Opcode::error)throw std::runtime_error(std::string(r.payload.begin(),r.payload.end()));
  if(r.opcode!=savlink::protocol::Opcode::response)throw std::runtime_error("Unexpected response");return r;
 }
 ~Session(){if(ssl)SSL_shutdown(ssl.get());}
};
std::uint64_t handle(const B&b){if(b.size()!=8)throw std::runtime_error("Bad handle");return g64(b,0);}
void close_h(Session&s,std::uint64_t h){s.req(savlink::protocol::Opcode::close,savlink::fsproto::encode_handle({h}));}
void list_dir(Session&s,const std::string&path){
 auto r=s.req(savlink::protocol::Opcode::list,B(path.begin(),path.end()));if(r.payload.size()<4)throw std::runtime_error("Bad LIST response");
 auto count=g32(r.payload,0);std::size_t p=4;std::cout<<"Remote folder "<<(path.empty()?"/":path)<<":\n";
 for(std::uint32_t i=0;i<count;i++){if(p+2>r.payload.size())throw std::runtime_error("Truncated LIST");auto n=g16(r.payload,p);p+=2;if(p+n+9>r.payload.size())throw std::runtime_error("Truncated entry");
 std::string name(r.payload.begin()+p,r.payload.begin()+p+n);p+=n;bool dir=r.payload[p++]!=0;auto z=g64(r.payload,p);p+=8;
 std::cout<<(dir?"[DIR]  ":"[FILE] ")<<name<<(dir?"":" ("+std::to_string(z)+" bytes)")<<"\n";}
 if(p!=r.payload.size())throw std::runtime_error("LIST trailing data");
}
void download_file(Session&s,const std::string&remote,const std::string&local){
 auto st=s.req(savlink::protocol::Opcode::stat,savlink::fsproto::encode_path({remote}));auto m=savlink::fsproto::decode_metadata(st.payload);
 if(m.type!=savlink::fsproto::EntryType::file)throw std::runtime_error("Not a remote file");
 auto o=s.req(savlink::protocol::Opcode::open,savlink::fsproto::encode_open({remote,savlink::fsproto::AccessMode::read,savlink::fsproto::CreateMode::open_existing}));auto h=handle(o.payload);
 auto tmp=local+".savlink-part";std::ofstream out(tmp,std::ios::binary|std::ios::trunc);if(!out)throw std::runtime_error("Cannot create local file");
 try{for(std::uint64_t off=0;off<m.size;){auto n=static_cast<std::uint32_t>(std::min<std::uint64_t>(1024U*1024U,m.size-off));
 auto r=s.req(savlink::protocol::Opcode::read,savlink::fsproto::encode_read({h,off,n}));if(r.payload.size()!=n)throw std::runtime_error("Short READ");
 out.write(reinterpret_cast<const char*>(r.payload.data()),r.payload.size());if(!out)throw std::runtime_error("Local write failed");off+=n;}
 out.close();close_h(s,h);std::filesystem::rename(tmp,local);
 }catch(...){out.close();std::filesystem::remove(tmp);try{close_h(s,h);}catch(...){}throw;}
 std::cout<<"Downloaded "<<m.size<<" bytes to "<<local<<"\n";
}
void upload_file(Session&s,const std::string&local,const std::string&remote){
 std::ifstream in(local,std::ios::binary);if(!in)throw std::runtime_error("Cannot open local file");auto size=std::filesystem::file_size(local);
 auto o=s.req(savlink::protocol::Opcode::open,savlink::fsproto::encode_open({remote,savlink::fsproto::AccessMode::write,savlink::fsproto::CreateMode::create_always}));auto h=handle(o.payload);
 B buf(1024U*1024U);try{for(std::uint64_t off=0;off<size;){auto n=static_cast<std::size_t>(std::min<std::uint64_t>(buf.size(),size-off));
 in.read(reinterpret_cast<char*>(buf.data()),n);if(static_cast<std::size_t>(in.gcount())!=n)throw std::runtime_error("Local read failed");
 B chunk(buf.begin(),buf.begin()+n);auto a=s.req(savlink::protocol::Opcode::write,savlink::fsproto::encode_write({h,off,chunk}));
 if(a.payload.size()!=4||g32(a.payload,0)!=n)throw std::runtime_error("WRITE acknowledgement mismatch");off+=n;}
 s.req(savlink::protocol::Opcode::flush,savlink::fsproto::encode_handle({h}));close_h(s,h);
 }catch(...){try{close_h(s,h);}catch(...){}throw;}std::cout<<"Uploaded "<<size<<" bytes to "<<remote<<"\n";
}
}
int main(int argc,char**argv){try{
 if(argc>=2&&std::string(argv[1])=="--pair"){if(argc<3||argc>4)throw std::runtime_error("Usage: savlink-termux --pair WINDOWS_IP [45823]");savlink::pairing::run_pair_client(argv[2],argc==4?std::stoi(argv[3]):45823,true);return 0;}
 if(argc>=2&&std::string(argv[1])=="--list"){if(argc<3||argc>5)throw std::runtime_error("Usage: savlink-termux --list IP [path] [port]");Session s(argv[2],argc==5?std::stoi(argv[4]):45825);list_dir(s,argc>=4?argv[3]:"");return 0;}
 if(argc>=2&&std::string(argv[1])=="--get"){if(argc<5||argc>6)throw std::runtime_error("Usage: savlink-termux --get IP remote-path local-file [port]");Session s(argv[2],argc==6?std::stoi(argv[5]):45825);download_file(s,argv[3],argv[4]);return 0;}
 if(argc>=2&&std::string(argv[1])=="--put"){if(argc<5||argc>6)throw std::runtime_error("Usage: savlink-termux --put IP local-file remote-path [port]");Session s(argv[2],argc==6?std::stoi(argv[5]):45825);upload_file(s,argv[3],argv[4]);return 0;}
 std::cout<<"SavLink Termux test client\n--pair IP [45823]\n--list IP [path] [port]\n--get IP remote-path local-file [port]\n--put IP local-file remote-path [port]\n";return 0;
 }catch(const std::exception&e){std::cerr<<"SavLink: "<<e.what()<<"\n";return 1;}}
