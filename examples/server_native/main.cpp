#include <WebSocket.h>
#include <websocket/SocketListener.h>
#include <array>
#include <charconv>
#include <cstdio>
#include <cstring>

namespace {
class PemFile {
    grasp::Buffer buffer_{0,grasp::Placement::Internal};
    bool secret_;
public:
    explicit PemFile(bool secret=false):secret_(secret){}
    ~PemFile() { if(secret_) { volatile auto* p=buffer_.data<unsigned char>(); for(std::size_t i=0;i<buffer_.size();++i)p[i]=0; } }
    bool load(const char* path) {
        auto* file=std::fopen(path,"rb"); if(!file)return false;
        const auto seek=std::fseek(file,0,SEEK_END); const auto size=std::ftell(file);
        if(seek||size<=0||size>65536||std::fseek(file,0,SEEK_SET)||!buffer_.resize(static_cast<std::size_t>(size))) {std::fclose(file);return false;}
        const auto count=std::fread(buffer_.data(),1,buffer_.size(),file);std::fclose(file);return count==buffer_.size();
    }
    std::string_view view()const { return {buffer_.data<char>(),buffer_.size()}; }
};
bool check(websocket::Result result,const char* action) {
    if(result)return true;
    std::fprintf(stderr,"%s: %s (code=%u)\n",action,result.message,static_cast<unsigned>(result.code));return false;
}
}
int main(int argc,char** argv) {
    if(argc!=5&&argc!=6) {
        std::fprintf(stderr,"Usage: websocket_server_example BIND PORT ORIGIN --plaintext\n"
                            "   or: websocket_server_example BIND PORT ORIGIN CERT_PEM KEY_PEM\n");return 2;
    }
    unsigned port=0;const auto end=argv[2]+std::strlen(argv[2]);
    const auto number=std::from_chars(argv[2],end,port);
    if(number.ec!=std::errc{}||number.ptr!=end||port>65535)return 2;
    const bool plaintext=argc==5&&std::string_view(argv[4])=="--plaintext";
    if(argc==5&&!plaintext)return 2;
    PemFile certificate,key(true);
    if(!plaintext&&(!certificate.load(argv[4])||!key.load(argv[5]))) {std::fprintf(stderr,"Cannot read server identity files (maximum 65536 bytes each)\n");return 2;}
    websocket::ListenerOptions options;
    options.bindAddress=argv[1];options.port=static_cast<std::uint16_t>(port);options.secure=!plaintext;
    options.certificatePem=certificate.view();options.privateKeyPem=key.view();
    websocket::SocketListener listener;
    if(!check(listener.open(options),"listen"))return 1;
    std::printf("READY %u\n",static_cast<unsigned>(listener.localPort()));std::fflush(stdout);
    const std::array<std::string_view,1> origins{argv[3]},protocols{"echo"};
    const auto endTime=websocket::monotonicMs()+60000;unsigned completed=0;
    for(unsigned accepted=0;accepted<10&&websocket::monotonicMs()<endTime;) {
        websocket::AcceptedTransport transport;
        auto result=listener.accept(transport,1000);
        if(!result&&(result.code==websocket::Code::Timeout||result.code==websocket::Code::TlsError))continue;
        if(!check(result,"accept TCP/TLS"))return 1;
        ++accepted;
        websocket::Server peer;websocket::ServerConfig config;
        config.target="/ws";config.allowedOrigins=origins;config.protocols=protocols;
        config.allowInsecurePlaintext=plaintext;
        result=peer.accept(transport,config);
        if(!result) {std::fprintf(stderr,"Upgrade rejected: %s\n",result.message);continue;}
        const auto peerDeadline=websocket::monotonicMs()+15000;
        while(websocket::monotonicMs()<peerDeadline) {
            websocket::Event event;result=peer.poll(event,100);
            if(!result&&result.code==websocket::Code::Timeout)continue;
            if(!result) {std::fprintf(stderr,"Peer ended: %s\n",result.message);break;}
            if(event.type==websocket::EventType::Closed) {++completed;break;}
            if(event.type==websocket::EventType::Text)result=peer.sendText(websocket::text(event.payload));
            else if(event.type==websocket::EventType::Binary)result=peer.sendBinary(event.payload);
            if(!result)break;
        }
        peer.disconnect();
    }
    listener.close();std::printf("WEBSOCKET_SERVER_EXAMPLE_STOPPED completed=%u\n",completed);return 0;
}
