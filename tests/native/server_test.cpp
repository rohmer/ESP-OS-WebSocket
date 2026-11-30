#include <WebSocket.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace websocket;
namespace {
std::size_t checks=0;
#define CHECK(value) do { ++checks; if(!(value)) { std::fprintf(stderr,"server check failed at %d: %s\n",__LINE__,#value); std::abort(); } } while(false)
struct Peer final:Transport {
    std::vector<std::uint8_t> input,output;
    std::size_t cursor{0},readLimit{SIZE_MAX},writeLimit{SIZE_MAX},readBudget{SIZE_MAX};
    bool closed{false},secure{false},badCount{false},readError{false},writeError{false};
    bool timeoutProgress{false};
    explicit Peer(std::string_view request={}) { push(bytes(request)); }
    void push(Bytes value) { input.insert(input.end(),value.begin(),value.end()); }
    void push(std::string_view value) { push(bytes(value)); }
    IoResult read(MutableBytes destination,std::uint32_t) noexcept override {
        if(badCount) return {IoCode::Ok,destination.size()+1};
        if(readError) return {IoCode::Error,0};
        const auto count=std::min({destination.size(),input.size()-cursor,readLimit,readBudget});
        if(count) std::memcpy(destination.data(),input.data()+cursor,count);
        cursor+=count;
        if(readBudget!=SIZE_MAX) readBudget-=count;
        if(count) return {timeoutProgress?IoCode::Timeout:IoCode::Ok,count};
        return {closed?IoCode::Closed:IoCode::Timeout,0};
    }
    IoResult write(Bytes source,std::uint32_t) noexcept override {
        if(writeError) return {IoCode::Error,0};
        const auto count=std::min(source.size(),writeLimit);
        output.insert(output.end(),source.begin(),source.begin()+static_cast<std::ptrdiff_t>(count));
        return {count?IoCode::Ok:IoCode::Timeout,count};
    }
    void close() noexcept override { closed=true; }
    bool isSecure() const noexcept override { return secure; }
    std::string sent() const { return {output.begin(),output.end()}; }
    void frame(Opcode opcode,Bytes payload,bool fin=true,bool masked=true) {
        FrameHeader header;header.opcode=opcode;header.fin=fin;header.masked=masked;header.payloadLength=payload.size();
        header.mask={0x12,0x34,0x56,0x78};
        std::array<std::uint8_t,14> encoded{};std::size_t count=0;
        CHECK(encodeFrameHeader(header,encoded,count));
        input.insert(input.end(),encoded.begin(),encoded.begin()+static_cast<std::ptrdiff_t>(count));
        std::vector<std::uint8_t> body(payload.begin(),payload.end());
        if(masked) applyMask(body,header.mask);
        push(body);
    }
    void frame(Opcode opcode,std::string_view value,bool fin=true,bool masked=true) { frame(opcode,bytes(value),fin,masked); }
};
constexpr std::array<std::string_view,1> origins{"http://localhost:8000"};
ServerConfig config() {
    ServerConfig result;result.allowedOrigins=origins;result.allowInsecurePlaintext=true;
    result.maxFrameBytes=512;result.maxMessageBytes=1024;result.maxHeaderBytes=2048;
    return result;
}
std::string request(std::string_view extra={}) {
    return "GET /ws HTTP/1.1\r\nHost: localhost:8765\r\nUpgrade: WebSocket\r\nConnection: keep-alive, UpGraDe\r\n"
           "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: http://localhost:8000\r\n"+
           std::string(extra)+"\r\n";
}
void replace(std::string& text,std::string_view before,std::string_view after) {
    const auto pos=text.find(before);CHECK(pos!=std::string::npos);text.replace(pos,before.size(),after);
}
void open(Server& server,Peer& peer,ServerConfig settings=config()) {
    CHECK(server.accept(peer,settings));CHECK(server.connected());
    CHECK(peer.sent().starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    CHECK(peer.sent().find("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n")!=std::string::npos);
    CHECK(peer.sent().find("Sec-WebSocket-Extensions:")==std::string::npos);
    peer.output.clear();
}
struct Frame { Opcode opcode;bool fin;std::vector<std::uint8_t> body; };
std::vector<Frame> decoded(const Peer& peer) {
    std::vector<Frame> output;Bytes rest(peer.output);
    while(!rest.empty()) {
        FrameHeader header;CHECK(decodeFrameHeader(rest,header,65536));CHECK(!header.masked);
        CHECK(rest.size()>=header.headerBytes+header.payloadLength);
        const auto body=rest.subspan(header.headerBytes,static_cast<std::size_t>(header.payloadLength));
        output.push_back({header.opcode,header.fin,{body.begin(),body.end()}});
        rest=rest.subspan(header.headerBytes+static_cast<std::size_t>(header.payloadLength));
    }
    return output;
}
Event event(Server& server) {
    Event output;
    for(unsigned attempt=0;attempt<200;++attempt) {
        const auto result=server.poll(output,100);
        if(result) return output;
        CHECK(result.code==Code::Timeout&&server.connected());
    }
    CHECK(false);return {};
}
void reject(std::string data,unsigned status,ServerConfig settings=config(),Code code=Code::ProtocolError) {
    Peer peer(data);Server server;
    const auto result=server.accept(peer,settings);
    CHECK(!result&&result.code==code);CHECK(!server.connected()&&peer.closed);
    const auto prefix="HTTP/1.1 "+std::to_string(status)+" ";
    CHECK(peer.sent().starts_with(prefix));CHECK(peer.sent().find("101 Switching")==std::string::npos);
    CHECK(peer.sent().find("Content-Length: 0\r\n")!=std::string::npos);
    if(status==426) CHECK(peer.sent().find("Sec-WebSocket-Version: 13\r\n")!=std::string::npos);
}
void handshake() {
    Peer peer(request("Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
                      "Sec-WebSocket-Protocol: other, chat, echo\r\nContent-Length: 0\r\nCookie: session=fixture\r\n"));
    const std::array<std::string_view,2> supported{"echo","chat"};
    auto settings=config();settings.protocols=supported;settings.requireProtocol=true;settings.expectedHost="localhost:8765";
    Server server;peer.writeLimit=3;
    CHECK(server.accept(peer,settings));CHECK(server.connected()&&server.selectedProtocol()=="echo");
    CHECK(peer.sent().find("Sec-WebSocket-Protocol: echo\r\n")!=std::string::npos);
    CHECK(peer.sent().find("Sec-WebSocket-Extensions:")==std::string::npos);
    CHECK(server.accept(peer,settings).code==Code::InvalidState&&server.connected()&&!peer.closed);
    server.disconnect();CHECK(peer.closed);
    Peer next(request());open(server,next);CHECK(server.selectedProtocol().empty());
    for(auto host:std::array<std::string_view,7>{"localhost","example.invalid:443","[::1]:8765","[2001:db8::1]",
            "[::ffff:192.0.2.1]:65535","[1:2:3:4:5:6:7:8]","[v1.example]"}) {
        auto data=request();replace(data,"localhost:8765",host);Peer valid(data);Server connection;
        auto hostSettings=config();hostSettings.expectedHost=host;open(connection,valid,hostSettings);
    }
}
void frames() {
    Peer peer(request());peer.frame(Opcode::Text,"coalesced");Server server;open(server,peer);
    auto value=event(server);CHECK(value.type==EventType::Text&&text(value.payload)=="coalesced");
    const std::array<std::uint8_t,2> euroPrefix{0xe2,0x82};const std::array<std::uint8_t,1> euroSuffix{0xac};
    peer.frame(Opcode::Text,"price ",false);peer.frame(Opcode::Continuation,euroPrefix,false);
    peer.frame(Opcode::Ping,"probe");peer.frame(Opcode::Pong,"unsolicited");peer.frame(Opcode::Continuation,euroSuffix);
    value=event(server);CHECK(value.type==EventType::Pong&&text(value.payload)=="unsolicited");
    const auto pongView=value.payload;CHECK(server.sendText("outbound"));CHECK(text(pongView)=="unsolicited");
    value=event(server);CHECK(value.type==EventType::Text&&text(value.payload)=="price \xe2\x82\xac");
    auto wire=decoded(peer);CHECK(wire.size()==2&&wire[0].opcode==Opcode::Pong&&text(wire[0].body)=="probe");
    peer.output.clear();const std::string large(1024,'a');CHECK(server.sendBinary(bytes(large)));
    wire=decoded(peer);CHECK(wire.size()==2&&!wire[0].fin&&wire[0].opcode==Opcode::Binary);
    CHECK(wire[1].fin&&wire[1].opcode==Opcode::Continuation&&wire[1].body.size()==512);
    peer.output.clear();CHECK(server.ping(bytes("server-probe")));CHECK(server.close(1000,"done"));
    peer.frame(Opcode::Ping,"closing");const std::array<std::uint8_t,5> closeBody{3,232,'b','y','e'};peer.frame(Opcode::Close,closeBody);
    value=event(server);CHECK(value.type==EventType::Closed&&value.closeCode==1000&&text(value.payload)=="bye"&&peer.closed);
    wire=decoded(peer);CHECK(wire.size()==3&&wire[0].opcode==Opcode::Ping&&wire[1].opcode==Opcode::Close&&wire[2].opcode==Opcode::Pong);
}
void partials() {
    for(std::size_t split:{1U,2U,3U,7U,126U,255U,299U}) {
        Peer peer(request());Server server;open(server,peer);
        std::string original(300,'z');peer.frame(Opcode::Text,original);
        peer.readBudget=8+split; // 16-bit masked-frame header + a partial payload.
        Event value;CHECK(server.poll(value,100).code==Code::Timeout&&server.connected());
        CHECK(server.sendText(std::string(700,'x')));CHECK(server.ping(bytes("probe")));
        peer.readBudget=SIZE_MAX;CHECK(server.poll(value,100));
        CHECK(value.type==EventType::Text&&text(value.payload)==original);
        const auto view=value.payload;CHECK(server.sendBinary(view));CHECK(text(view)==original);
    }
    Peer peer(request());Server server;open(server,peer);peer.readLimit=1;peer.timeoutProgress=true;
    peer.frame(Opcode::Binary,"short chunks");
    const auto value=event(server);CHECK(value.type==EventType::Binary&&text(value.payload)=="short chunks");
}
void rejectionCases() {
    const std::array<std::pair<std::string_view,std::string_view>,37> changes{{
        {"GET /ws HTTP/1.1","POST /ws HTTP/1.1"},{"HTTP/1.1","HTTP/1.0"},
        {"GET /ws ","GET ws "},{"GET /ws ","GET /ws#fragment "},
        {"Host: localhost:8765\r\n",""},{"Host: localhost:8765","Host: "},
        {"Host: localhost:8765","Host: user@localhost"},{"Host: localhost:8765","Host: localhost:no"},
        {"Upgrade: WebSocket\r\n",""},{"Upgrade: WebSocket","Upgrade: h2c"},
        {"Connection: keep-alive, UpGraDe\r\n",""},{"Connection: keep-alive, UpGraDe","Connection: keep-alive"},
        {"Connection: keep-alive, UpGraDe","Connection: Upgrade,"},
        {"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",""},
        {"dGhlIHNhbXBsZSBub25jZQ==","bad"},{"dGhlIHNhbXBsZSBub25jZQ==","dGhlIHNhbXBsZSBub25jZR=="},
        {"Sec-WebSocket-Version: 13\r\n",""},{"Sec-WebSocket-Version: 13","Sec-WebSocket-Version: 013"},
        {"Sec-WebSocket-Version: 13","Sec-WebSocket-Version: 13,8"},
        {"Sec-WebSocket-Version: 13","Sec-WebSocket-Version: 256"},
        {"Origin: http://localhost:8000","Origin: "},{"Origin: http://localhost:8000","Origin: a b"},
        {"Host: localhost:8765","Host : localhost:8765"},{"Upgrade: WebSocket"," Upgrade: WebSocket"},
        {"Host: localhost:8765","Host: localhost\nInjected: x"},
        {"Host: localhost:8765","Host: localhost\rInjected: x"},
        {"Host: localhost:8765","Host: [::1"},{"Host: localhost:8765","Host: [::1]:65536"},
        {"Host: localhost:8765","Host: [foo]"},{"Host: localhost:8765","Host: [:::1]"},
        {"Host: localhost:8765","Host: [1:2:3:4:5:6:7]"},{"Host: localhost:8765","Host: [1:2:3:4:5:6:7:8::]"},
        {"Host: localhost:8765","Host: [::ffff:300.2.3.4]"},{"Host: localhost:8765","Host: <script>"},
        {"Host: localhost:8765","Host: bad%xy.invalid"},{"Host: localhost:8765","Host: [v1.]"},
        {"GET /ws HTTP/1.1","GET  HTTP/1.1"},
    }};
    for(auto [before,after]:changes) { auto data=request();replace(data,before,after);reject(data,400); }
    const std::array<std::string_view,19> extras{
        "Host: localhost:8765\r\n","Upgrade: websocket\r\n","Connection: Upgrade\r\n",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n","Sec-WebSocket-Version: 13\r\n",
        "Origin: http://localhost:8000\r\n","Content-Length: 1\r\n","Content-Length: 00\r\n",
        "Content-Length: 0\r\nContent-Length: 0\r\n","Transfer-Encoding: chunked\r\n",
        "Sec-WebSocket-Protocol: echo, echo\r\n","Sec-WebSocket-Protocol: echo,\r\n",
        "Sec-WebSocket-Protocol: echo\r\nSec-WebSocket-Protocol: chat\r\n",
        "Sec-WebSocket-Protocol: bad token\r\n","Sec-WebSocket-Extensions: \r\n",
        "Sec-WebSocket-Extensions: permessage-deflate; =x\r\n",
        "Sec-WebSocket-Extensions: permessage-deflate; x=\"bad value\"\r\n",
        "Sec-WebSocket-Extensions: permessage-deflate,\r\n",
        "Sec-WebSocket-Extensions: permessage-deflate\r\nSec-WebSocket-Extensions: other\r\n"
    };
    for(auto extra:extras) reject(request(extra),400);
    std::string manyProtocols="Sec-WebSocket-Protocol: ";
    for(unsigned i=0;i<33;++i) { if(i)manyProtocols+=", ";manyProtocols+="p"+std::to_string(i); }
    reject(request(manyProtocols+"\r\n"),400);
    auto data=request();replace(data,"Sec-WebSocket-Version: 13","Sec-WebSocket-Version: 8");reject(data,426,config(),Code::Unsupported);
    data=request();replace(data,"GET /ws ","GET /other ");reject(data,404);
    data=request();replace(data,"Origin: http://localhost:8000","Origin: https://evil.invalid");reject(data,403);
    data=request();replace(data,"Origin: http://localhost:8000\r\n","");reject(data,403);
    auto settings=config();settings.expectedHost="example.invalid";reject(request(),403,settings);
    settings=config();const std::array<std::string_view,1> protocols{"missing"};settings.protocols=protocols;settings.requireProtocol=true;reject(request(),400,settings);
    settings=config();settings.maxHeaderBytes=256;reject(request("X-Pad: "+std::string(300,'x')+"\r\n"),431,settings,Code::MessageTooLarge);
    reject("GET /ws HTTP/1.1\r\n",408,config(),Code::Timeout);
    data=request();data[data.find("Host:")+7]='\0';reject(data,400);
}
void policiesAndOwnership() {
    {
        Peer peer(request());peer.secure=true;Server server;auto settings=config();settings.allowInsecurePlaintext=false;open(server,peer,settings);
    }
    {
        Peer peer(request());Server server;auto settings=config();settings.allowInsecurePlaintext=false;
        CHECK(server.accept(peer,settings).code==Code::InsecureTransport&&peer.closed&&peer.output.empty());
    }
    {
        Peer peer(request());Server server;auto settings=config();settings.placement=grasp::Placement::RequireExternal;
        CHECK(server.accept(peer,settings).code==Code::NoMemory&&peer.closed);CHECK(peer.sent().starts_with("HTTP/1.1 503 "));
    }
    {
        Peer peer(request());Server server;auto settings=config();settings.maxFrameBytes=124;
        CHECK(server.accept(peer,settings).code==Code::InvalidArgument&&peer.closed&&peer.output.empty());
    }
    {
        const std::array<std::string_view,2> duplicates{"echo","echo"};
        Peer peer(request());Server server;auto settings=config();settings.protocols=duplicates;
        CHECK(server.accept(peer,settings).code==Code::InvalidArgument&&peer.closed&&peer.output.empty());
    }
    {
        Peer peer(request());Server server;auto settings=config();settings.requireProtocol=true;
        CHECK(server.accept(peer,settings).code==Code::InvalidArgument&&peer.closed&&peer.output.empty());
    }
    {
        Peer peer(request());Server server;auto settings=config();settings.allowedOrigins={};settings.allowAnyOrigin=true;
        open(server,peer,settings);
    }
    {
        auto missing=request();replace(missing,"Origin: http://localhost:8000\r\n","");
        Peer peer(missing);Server server;auto settings=config();settings.allowedOrigins={};settings.allowMissingOrigin=true;open(server,peer,settings);
    }
    {
        auto missing=request();replace(missing,"Origin: http://localhost:8000\r\n","");
        auto settings=config();settings.allowedOrigins={};settings.allowAnyOrigin=true;reject(missing,403,settings);
    }
    {
        struct Auth { Server* server;Peer* peer;ServerConfig* settings;unsigned calls{0};bool allowed{true}; };
        auto settings=config();Peer peer(request("Cookie: session=fixture\r\n"));Server server;
        Auth auth{&server,&peer,&settings};settings.authorizeContext=&auth;
        settings.authorize=[](void* context,const UpgradeRequest& data) noexcept {
            auto& state=*static_cast<Auth*>(context);++state.calls;
            CHECK(!state.server->connected());CHECK(state.peer->output.empty());
            CHECK(data.target=="/ws"&&data.host=="localhost:8765"&&data.origin==origins[0]);
            CHECK(data.headers.find("Cookie: session=fixture\r\n")!=std::string_view::npos);
            CHECK(state.server->accept(*state.peer,*state.settings).code==Code::InvalidState);
            return state.allowed;
        };
        open(server,peer,settings);CHECK(auth.calls==1);server.disconnect();
        Peer denied(request("Cookie: session=fixture\r\n"));auth.peer=&denied;auth.allowed=false;
        CHECK(server.accept(denied,settings).code==Code::ProtocolError&&denied.closed&&auth.calls==2);
        CHECK(denied.sent().starts_with("HTTP/1.1 403 "));
    }
    for(unsigned i=0;i<128;++i) { Peer peer(request()); { Server server;open(server,peer); } CHECK(peer.closed); }
    for(unsigned which=0;which<4;++which) {
        Peer peer(request());Server server;
        if(which==0)peer.badCount=true;
        if(which==1)peer.readError=true;
        if(which==2)peer.writeError=true;
        if(which==3)peer.writeLimit=0;
        const auto result=server.accept(peer,config());
        CHECK(!result&&peer.closed&&!server.connected());
        CHECK(result.code==(which==3?Code::Timeout:Code::TransportError));
    }
}
void badFrames() {
    {
        Peer peer(request());Server server;open(server,peer);peer.frame(Opcode::Text,"unmasked",true,false);
        Event output;CHECK(server.poll(output,100).code==Code::ProtocolError&&peer.closed);
        auto wire=decoded(peer);CHECK(wire.size()==1&&wire[0].opcode==Opcode::Close);
    }
    {
        Peer peer(request());Server server;open(server,peer);peer.frame(Opcode::Text,std::string_view("\xc0\x80",2));
        Event output;CHECK(server.poll(output,100).code==Code::ProtocolError&&peer.closed);
        auto wire=decoded(peer);CHECK(wire[0].body==std::vector<std::uint8_t>({3,239}));
    }
    {
        Peer peer(request());Server server;open(server,peer);peer.frame(Opcode::Continuation,"orphan");
        Event output;CHECK(server.poll(output,100).code==Code::ProtocolError&&peer.closed);
    }
    {
        Peer peer(request());Server server;open(server,peer);peer.frame(Opcode::Binary,std::string(513,'x'));
        Event output;CHECK(server.poll(output,100).code==Code::MessageTooLarge&&peer.closed);
    }
    {
        Peer peer(request());Server server;open(server,peer);
        for(unsigned i=0;i<3;++i) peer.frame(i?Opcode::Continuation:Opcode::Binary,std::string(512,'x'),false);
        Event output;CHECK(server.poll(output,100).code==Code::MessageTooLarge&&peer.closed);
    }
    {
        Peer peer(request());Server server;open(server,peer);const std::array<std::uint8_t,2> status{3,232};peer.frame(Opcode::Close,status);
        const auto value=event(server);CHECK(value.type==EventType::Closed&&value.closeCode==1000&&peer.closed);
        CHECK(decoded(peer).size()==1);
    }
}
}
int main() {
    handshake();frames();partials();rejectionCases();policiesAndOwnership();badFrames();
    std::printf("WEBSOCKET_SERVER_OK checks=%zu ownership_cycles=128 partial_receive_send_cases=7\n",checks);
}
