#include <WebSocket.h>
#include <websocket/SocketTransport.h>
#include <array>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <string_view>

namespace {
bool check(websocket::Result result, const char* operation) {
    if(result)return true;
    std::fprintf(stderr,"%s failed: %s (code=%u)\n",operation,result.message,static_cast<unsigned>(result.code));
    return false;
}
bool readCa(const char* path, grasp::Buffer& output) {
    std::FILE* file=std::fopen(path,"rb");
    if(!file)return false;
    const auto seek=std::fseek(file,0,SEEK_END);const auto size=std::ftell(file);
    if(seek || size<=0 || size>65536 || std::fseek(file,0,SEEK_SET)) {std::fclose(file);return false;}
    if(!output.resize(static_cast<std::size_t>(size))) {std::fclose(file);return false;}
    const auto count=std::fread(output.data(),1,output.size(),file);std::fclose(file);
    return count==output.size();
}
}

int main(int argc,char** argv) {
    if(argc<4 || argc>5) {
        std::fprintf(stderr,"Usage: websocket_example HOST PORT TARGET [--plaintext | CA_FILE]\n");
        return 2;
    }
    unsigned port=0;const auto parsed=std::from_chars(argv[2],argv[2]+std::strlen(argv[2]),port);
    if(parsed.ec!=std::errc{} || parsed.ptr!=argv[2]+std::strlen(argv[2]) || !port || port>65535 || std::strlen(argv[1])>253)return 2;
    const bool plaintext=argc==5 && std::string_view(argv[4])=="--plaintext";
    grasp::Buffer ca(0,grasp::Placement::Internal);
    if(argc==5 && !plaintext && !readCa(argv[4],ca)) {std::fprintf(stderr,"Cannot read CA PEM file (maximum 65536 bytes)\n");return 2;}
    // Declare the borrowed transport first so it outlives the client.
    websocket::SocketTransport transport;websocket::Client client;
    websocket::SocketOptions endpoint;endpoint.host=argv[1];endpoint.port=static_cast<std::uint16_t>(port);
    endpoint.secure=!plaintext;endpoint.caPem={ca.data<char>(),ca.size()};
    if(!check(transport.open(endpoint),"transport open"))return 1;
    std::array<char,264> authority{};
    const bool ipv6=std::strchr(argv[1],':')!=nullptr;
    (void)std::snprintf(authority.data(),authority.size(),ipv6?"[%s]:%u":"%s:%u",argv[1],port);
    websocket::Config config;config.host=authority.data();config.target=argv[3];
    config.allowInsecurePlaintext=plaintext;
    if(!check(client.connect(transport,config),"WebSocket upgrade"))return 1;
    constexpr std::string_view message="hello from ESP-OS";
    if(!check(client.sendText(message),"send text"))return 1;
    bool echoed=false;const auto deadline=websocket::monotonicMs()+10000;
    while(websocket::monotonicMs()<deadline) {
        websocket::Event event;const auto result=client.poll(event,250);
        if(!result && result.code==websocket::Code::Timeout)continue;
        if(!check(result,"poll"))return 1;
        if(event.type==websocket::EventType::Text && websocket::text(event.payload)==message) {echoed=true;break;}
        if(event.type==websocket::EventType::Closed)break;
    }
    if(!echoed) {std::fprintf(stderr,"Expected text echo was not received\n");return 1;}
    if(!check(client.close(),"close handshake"))return 1;
    bool closed=false;const auto closeDeadline=websocket::monotonicMs()+5000;
    while(websocket::monotonicMs()<closeDeadline) {
        websocket::Event event;const auto result=client.poll(event,250);
        if(!result && result.code==websocket::Code::Timeout)continue;
        if(!check(result,"close poll"))return 1;
        if(event.type==websocket::EventType::Closed){closed=true;break;}
    }
    if(!closed) {std::fprintf(stderr,"Peer did not complete the close handshake\n");return 1;}
    std::puts("WEBSOCKET_EXAMPLE_OK echo=1 close=1");return 0;
}
