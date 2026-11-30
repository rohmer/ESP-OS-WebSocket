#include <WebSocket.h>
#include <websocket/SocketListener.h>
#include <array>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>

#define CHECK(value) do {if(!(value)){std::fprintf(stderr,"server CLI failed line %d: %s\n",__LINE__,#value);return 2;}}while(false)
int main(int argc,char** argv) {
    using namespace websocket;
    if(argc!=6)return 3;
    unsigned port=0;const auto end=argv[1]+std::strlen(argv[1]);const auto parsed=std::from_chars(argv[1],end,port);
    if(parsed.ec!=std::errc{}||parsed.ptr!=end||port>65535)return 3;
    std::string_view mode=argv[2];const bool tls=mode.starts_with("tls-");
    if(tls)mode.remove_prefix(4);
    auto load=[](const char* name){std::ifstream input(name,std::ios::binary);return std::string(std::istreambuf_iterator<char>(input),{});};
    std::string cert,key;
    if(tls){cert=load(argv[3]);key=load(argv[4]);CHECK(!cert.empty()&&!key.empty());}
    ListenerOptions options;options.port=static_cast<std::uint16_t>(port);options.secure=tls;
    options.certificatePem=cert;options.privateKeyPem=key;options.handshakeTimeoutMs=1000;
    SocketListener listener;auto result=listener.open(options);
    if(!result){std::fprintf(stderr,"listen: %s\n",result.message);return 2;}
    std::printf("READY %u\n",static_cast<unsigned>(listener.localPort()));std::fflush(stdout);
    AcceptedTransport transport;result=listener.accept(transport,30000);
    if(mode=="reject-tls") {
        CHECK(!result&&result.code==Code::TlsError);CHECK(listener.isOpen());
        std::puts("WEBSOCKET_SERVER_TLS_REJECTION_OK");return 0;
    }
    if(mode=="silent-tls") {
        CHECK(!result&&result.code==Code::Timeout);CHECK(listener.isOpen());
        std::puts("WEBSOCKET_SERVER_TLS_TIMEOUT_OK");return 0;
    }
    if(!result){std::fprintf(stderr,"TCP/TLS accept: %s code=%u\n",result.message,static_cast<unsigned>(result.code));return 2;}
    CHECK(transport.connected()&&transport.isSecure()==tls);
    // Accepted transport owns everything needed after closing its listener.
    listener.close();CHECK(!listener.isOpen()&&transport.connected());
    Server peer;ServerConfig config;
    const std::array<std::string_view,1> origins{argv[5]},protocols{"echo"};
    config.allowedOrigins=origins;config.protocols=protocols;config.requireProtocol=true;
    config.allowInsecurePlaintext=!tls;config.maxFrameBytes=4096;config.maxMessageBytes=8192;config.timeoutMs=1000;
    result=peer.accept(transport,config);
    if(mode.starts_with("bad-")) {
        CHECK(!result&&!transport.connected());std::puts("WEBSOCKET_SERVER_UPGRADE_REJECTION_OK");return 0;
    }
    if(!result){std::fprintf(stderr,"Upgrade: %s code=%u\n",result.message,static_cast<unsigned>(result.code));return 2;}
    CHECK(peer.connected()&&peer.selectedProtocol()=="echo");
    if(mode=="unmasked"||mode=="invalid-utf8"||mode=="continuation"||mode=="oversize") {
        Event event;
        do {result=peer.poll(event,1000);}while(result&&event.type==EventType::None);
        CHECK(!result&&!transport.connected());
        CHECK(result.code==(mode=="oversize"?Code::MessageTooLarge:Code::ProtocolError));
        std::puts("WEBSOCKET_SERVER_FRAME_REJECTION_OK");return 0;
    }
    CHECK(peer.ping(bytes("server-probe")));
    unsigned texts=0,binaries=0,pongs=0,closes=0;
    const auto deadline=monotonicMs()+10000;
    while(!closes&&monotonicMs()<deadline) {
        Event event;result=peer.poll(event,500);
        if(!result&&result.code==Code::Timeout)continue;
        if(!result){std::fprintf(stderr,"poll: %s\n",result.message);return 2;}
        if(event.type==EventType::Text){++texts;CHECK(peer.sendText(text(event.payload)));}
        else if(event.type==EventType::Binary){++binaries;CHECK(peer.sendBinary(event.payload));}
        else if(event.type==EventType::Pong){CHECK(text(event.payload)=="server-probe");++pongs;}
        else if(event.type==EventType::Closed){CHECK(event.closeCode==1000);++closes;}
    }
    CHECK(texts==1&&binaries==1&&pongs==1&&closes==1&&!transport.connected());
    std::puts("WEBSOCKET_SERVER_WIRE_OK text=1 binary=1 ping_pong=1 close=1 listener_independent=1");
    return 0;
}
