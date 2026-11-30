#include <WebSocket.h>
#include <websocket/SocketTransport.h>
#include <array>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <utility>

#define CHECK(value) do { if(!(value)) { std::fprintf(stderr,"CHECK failed at %d: %s\n",__LINE__,#value); return 2; } } while(false)
int main(int argc, char** argv) {
    using namespace websocket;
    if(argc==1) {
        SocketTransport transport; std::array<std::uint8_t,32> random{};
        CHECK(!transport.connected() && !transport.isSecure());
        CHECK(transport.read(random,0).code==IoCode::Closed);
        CHECK(transport.write(random,0).code==IoCode::Closed);
        transport.close();transport.close();
        SocketOptions options;options.host="";
        CHECK(transport.open(options).code==Code::InvalidArgument);
        options.host="localhost";options.port=0;
        CHECK(transport.open(options).code==Code::InvalidArgument);
        options.port=80;options.host=std::string_view("local\0host",10);
        CHECK(transport.open(options).code==Code::InvalidArgument);
        std::string longHost(254,'x');options.host=longHost;
        CHECK(transport.open(options).code==Code::InvalidArgument);
        options.host="localhost";options.secure=false;options.caPem="not used";
        CHECK(transport.open(options).code==Code::InvalidArgument);
        options.secure=true;options.caPem={};options.useCertificateBundle=true;
        CHECK(transport.open(options).code==Code::Unsupported);
        options.useCertificateBundle=false;
        if(!SocketTransport::tlsAvailable())CHECK(transport.open(options).code==Code::Unsupported);
        SocketTransport moved(std::move(transport));
        CHECK(!moved.connected() && !transport.connected());
        CHECK(randomBytes(random));CHECK(randomBytes({}));
        const auto before=monotonicMs();CHECK(monotonicMs()>=before);
        std::puts("WEBSOCKET_SOCKET_OPTIONS_OK");return 0;
    }
    // Native interop CLI: HOST PORT MODE CA_FILE_OR_DASH.
    if(argc!=5)return 3;
    unsigned port=0;const auto parsed=std::from_chars(argv[2],argv[2]+std::strlen(argv[2]),port);
    if(parsed.ec!=std::errc{} || !port || port>65535)return 3;
    const std::string_view mode=argv[3];
    const bool tls=mode.starts_with("tls-");
    std::string pem;
    if(std::string_view(argv[4])!="-") {
        std::ifstream input(argv[4],std::ios::binary);
        if(!input)return 3;
        pem.assign(std::istreambuf_iterator<char>(input),{});
    }
    SocketOptions options;options.host=argv[1];options.port=static_cast<std::uint16_t>(port);
    // Windows can spend about two seconds rejecting localhost's IPv6 address
    // before trying the IPv4-only fixture. Positive identity tests allow that
    // platform fallback; the explicit silent-handshake deadline stays 50 ms.
    options.secure=tls;options.caPem=pem;options.connectTimeoutMs=mode=="tls-timeout"?50:5000;
    SocketTransport original;const auto opened=original.open(options);
    if(mode=="tls-reject" || mode=="tls-timeout") {
        CHECK(!opened && !original.connected() && !original.isSecure());
        CHECK(opened.code==(mode=="tls-timeout"?Code::Timeout:Code::TlsError));
        std::puts("WEBSOCKET_TLS_REJECTION_OK");return 0;
    }
    if(!opened){std::fprintf(stderr,"open: %s\n",opened.message);return 4;}
    CHECK(original.connected() && original.isSecure()==tls);
    SocketTransport transport(std::move(original));
    CHECK(!original.connected() && transport.connected());
    std::array<std::uint8_t,1> probe{0xA5};const auto waiting=transport.read(probe,0);
    CHECK(waiting.code==IoCode::Timeout && waiting.count==0 && probe[0]==0xA5);
    CHECK(transport.read({},0).code==IoCode::Ok && transport.write({},0).code==IoCode::Ok);

    Client client;Config config;
    const std::string authority=std::string(argv[1])+":"+argv[2];
    config.host=authority;config.target="/echo?test=1";
    const std::array<std::string_view,1> protocols{"echo"};config.protocols=protocols;
    config.allowInsecurePlaintext=!tls;config.maxFrameBytes=8192;config.timeoutMs=2000;
    const auto handshake=client.connect(transport,config);
    if(mode=="bad-upgrade") {
        CHECK(!handshake && handshake.code==Code::ProtocolError && !transport.connected());
        std::puts("WEBSOCKET_UPGRADE_REJECTION_OK");return 0;
    }
    if(!handshake){std::fprintf(stderr,"handshake: %s\n",handshake.message);return 4;}
    CHECK(client.connected() && client.selectedProtocol()=="echo");
    if(mode!="wire" && mode!="tls-wire") {
        Event event;Result result;
        do {result=client.poll(event,1000);} while(result && event.type==EventType::None);
        CHECK(!result && !transport.connected());
        CHECK(result.code==(mode=="oversize"?Code::MessageTooLarge:Code::ProtocolError));
        std::puts("WEBSOCKET_FRAME_REJECTION_OK");return 0;
    }
    CHECK(client.sendText("hello from ESP-OS"));
    std::array<std::uint8_t,4097> body{};
    for(std::size_t i=0;i<body.size();++i)body[i]=static_cast<std::uint8_t>((i*31+7)&255);
    CHECK(client.sendBinary(body));CHECK(client.ping(bytes("client-probe")));
    unsigned texts=0,binaries=0,pongs=0,closes=0;
    const auto deadline=monotonicMs()+5000;
    while(!closes && monotonicMs()<deadline) {
        Event event;const auto result=client.poll(event,500);
        if(!result && result.code==Code::Timeout)continue;
        if(!result){std::fprintf(stderr,"poll: %s\n",result.message);return 4;}
        if(event.type==EventType::Text){CHECK(text(event.payload)=="hi \xce\xb1");++texts;}
        else if(event.type==EventType::Binary){CHECK(event.payload.size()==3 && event.payload[0]==0 && event.payload[1]==1 && event.payload[2]==2);++binaries;}
        else if(event.type==EventType::Pong){CHECK(text(event.payload)=="client-probe");++pongs;}
        else if(event.type==EventType::Closed){CHECK(event.closeCode==1000);++closes;}
    }
    CHECK(texts==1 && binaries==1 && pongs==1 && closes==1);
    CHECK(!client.connected() && !transport.connected());
    std::puts("WEBSOCKET_WIRE_OK text=1 binary=1 fragmented_utf8=1 ping_pong=1 close=1");
    return 0;
}
