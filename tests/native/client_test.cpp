#include <WebSocket.h>
#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
using namespace websocket;
namespace {
std::size_t checks=0;
void checked(bool condition,int line) {
    ++checks;
    if(!condition) { std::fprintf(stderr,"client check failed at line %d, check %zu\n",line,checks); std::abort(); }
}
#define check(value) checked((value),__LINE__)
struct Fake final:Transport {
    std::vector<std::uint8_t> input,output;
    std::size_t cursor=0,readLimit=SIZE_MAX,writeLimit=SIZE_MAX,readCalls=0;
    std::size_t timeoutEvery=0;
    bool closed=false,handshake=true,secure=false,writeError=false,invalidCount=false;
    std::string responseOverride;
    void push(Bytes data) { input.insert(input.end(),data.begin(),data.end()); }
    void response() {
        if(!handshake) return;
        const std::string request(output.begin(),output.end());
        if(request.find("\r\n\r\n")==std::string::npos) return;
        const auto keyStart=request.find("Sec-WebSocket-Key: "); check(keyStart!=std::string::npos);
        const auto begin=keyStart+19; const auto end=request.find("\r\n",begin);
        std::array<char,28> accept{}; check(bool(computeAccept(std::string_view(request).substr(begin,end-begin),accept)));
        const auto value=responseOverride.empty() ?
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: "+std::string(accept.data(),28)+"\r\n\r\n" : responseOverride;
        std::vector<std::uint8_t> prefix(value.begin(),value.end());
        input.insert(input.begin(),prefix.begin(),prefix.end()); handshake=false;
    }
    IoResult read(MutableBytes destination,std::uint32_t) noexcept override {
        response(); ++readCalls;
        if(invalidCount) return {IoCode::Ok,destination.size()+1};
        if(cursor==input.size()) return {closed?IoCode::Closed:IoCode::Timeout,0};
        const auto count=std::min({destination.size(),input.size()-cursor,readLimit});
        std::memcpy(destination.data(),input.data()+cursor,count); cursor+=count;
        return {timeoutEvery&&readCalls%timeoutEvery==0?IoCode::Timeout:IoCode::Ok,count};
    }
    IoResult write(Bytes source,std::uint32_t) noexcept override {
        if(writeError) return {IoCode::Error,0};
        const auto count=std::min(source.size(),writeLimit);
        output.insert(output.end(),source.begin(),source.begin()+static_cast<std::ptrdiff_t>(count));
        return {count?IoCode::Ok:IoCode::Timeout,count};
    }
    bool isSecure() const noexcept override { return secure; }
    void close() noexcept override { closed=true; }
};
Config config() { Config c; c.host="localhost:8765"; c.allowInsecurePlaintext=true; c.maxFrameBytes=125; c.maxMessageBytes=512; c.maxHeaderBytes=1024; return c; }
void frame(Fake& f,std::uint8_t opcode,Bytes payload,bool fin=true) {
    f.input.push_back(static_cast<std::uint8_t>(opcode|(fin?128:0)));
    if(payload.size()<126) f.input.push_back(static_cast<std::uint8_t>(payload.size()));
    else { f.input.push_back(126); f.input.push_back(static_cast<std::uint8_t>(payload.size()>>8)); f.input.push_back(static_cast<std::uint8_t>(payload.size())); }
    f.push(payload);
}
void frame(Fake& f,std::uint8_t opcode,std::string_view payload,bool fin=true) { frame(f,opcode,bytes(payload),fin); }
Event receive(Client& client) {
    Event e; for(int i=0;i<1000;++i) {
        const auto r=client.poll(e,100);
        if(r) return e;
        check(r.code==Code::Timeout);
    }
    check(false); return {};
}
struct Decoded { Opcode opcode; bool fin; std::vector<std::uint8_t> body; };
std::vector<Decoded> outbound(const Fake& fake) {
    std::vector<Decoded> result; Bytes rest(fake.output);
    while(!rest.empty()) {
        FrameHeader h; check(bool(decodeFrameHeader(rest,h,65536))); check(h.masked);
        check(rest.size()>=h.headerBytes+h.payloadLength);
        auto payload=rest.subspan(h.headerBytes,static_cast<std::size_t>(h.payloadLength));
        Decoded d{h.opcode,h.fin,{payload.begin(),payload.end()}}; applyMask(d.body,h.mask);
        result.push_back(std::move(d)); rest=rest.subspan(h.headerBytes+static_cast<std::size_t>(h.payloadLength));
    }
    return result;
}
void opened(Client& client,Fake& fake) { check(bool(client.connect(fake,config()))); check(client.connected()); fake.output.clear(); }

void validFlow() {
    Fake f; f.readLimit=3; f.writeLimit=2;
    frame(f,1,"coalesced"); // First frame arrives with the HTTP Upgrade response.
    Client c; opened(c,f);
    auto e=receive(c); check(e.type==EventType::Text&&text(e.payload)=="coalesced");
    frame(f,1,"hel",false); frame(f,9,"ping"); frame(f,10,"unsolicited"); frame(f,0,"lo");
    e=receive(c); check(e.type==EventType::Pong&&text(e.payload)=="unsolicited");
    e=receive(c); check(e.type==EventType::Text&&text(e.payload)=="hello");
    auto sent=outbound(f); check(sent.size()==1&&sent[0].opcode==Opcode::Pong&&text(sent[0].body)=="ping");
    f.output.clear(); std::string large(300,'a'); check(bool(c.sendText(large)));
    sent=outbound(f); check(sent.size()==3); check(sent[0].opcode==Opcode::Text&&!sent[0].fin);
    check(sent[1].opcode==Opcode::Continuation&&!sent[1].fin&&sent[2].fin);
    std::string combined; for(auto& d:sent) combined+=text(d.body); check(combined==large);
    f.output.clear(); check(bool(c.sendBinary({}))); check(bool(c.ping()));
    sent=outbound(f); check(sent.size()==2&&sent[0].body.empty()&&sent[1].opcode==Opcode::Ping);
    f.output.clear(); check(bool(c.close(1000,"done"))); check(c.state()==State::Closing);
    check(c.sendText("forbidden").code==Code::NotConnected);
    const std::array<std::uint8_t,5> closeBody{3,232,'b','y','e'}; frame(f,8,closeBody);
    e=receive(c); check(e.type==EventType::Closed&&e.closeCode==1000&&text(e.payload)=="bye"); check(f.closed);
}
void partials() {
    Fake f; Client c; opened(c,f); f.readLimit=1; f.timeoutEvery=2;
    const std::array<std::uint8_t,2> a{0xe2,0x82}; const std::array<std::uint8_t,1> b{0xac};
    frame(f,1,a,false); frame(f,0,b); auto e=receive(c);
    check(e.type==EventType::Text&&e.payload.size()==3&&e.payload[2]==0xac);
    Event none; check(c.poll(none).code==Code::Timeout&&c.connected());
    frame(f,2,"abc"); const auto limit=f.input.size(); f.input.resize(limit-2);
    check(c.poll(none).code==Code::Timeout&&c.connected());
    f.input.push_back('b'); f.input.push_back('c'); e=receive(c); check(text(e.payload)=="abc");
    check(c.sendText(std::string_view("\xc0\x80",2)).code==Code::InvalidArgument&&c.connected());
    check(c.close(1005).code==Code::InvalidArgument&&c.connected());
    check(c.close(1000,std::string(124,'x')).code==Code::InvalidArgument);
    check(c.ping(bytes(std::string(126,'x'))).code==Code::InvalidArgument);
    check(c.sendBinary(bytes(std::string(513,'x'))).code==Code::MessageTooLarge&&c.connected());
}
void badFrames() {
    const std::vector<std::vector<std::uint8_t>> invalid{
        {0x81,0x80,0,0,0,0}, // Masked server.
        {0x80,0}, // Continuation without a message.
        {0x83,0}, {0xc1,0}, {0x09,0}, {0x89,126,0,126},
        {0x88,1,0}, {0x88,2,3,237}, // Forbidden close code 1005.
        {0x81,2,0xc0,0x80}, {0x81,1,0xe2},
        {0x88,4,3,232,0xed,0xa0},
        {0x82,126,0,126}, // Exceeds frame limit.
        {0x82,127,0x80,0,0,0,0,0,0,0},
    };
    for(const auto& packet:invalid) {
        Fake f; Client c; opened(c,f); f.push(packet); Event e;
        auto r=c.poll(e,100); check(!r&&r.code!=Code::Timeout&&c.state()==State::Closed&&f.closed);
        const auto sent=outbound(f); check(sent.size()==1&&sent[0].opcode==Opcode::Close);
    }
    { Fake f; Client c; opened(c,f); frame(f,1,"a",false); frame(f,1,"b"); Event e; check(c.poll(e,100).code==Code::ProtocolError); }
    { Fake f; Client c; opened(c,f); for(int i=0;i<5;++i) frame(f,i?0:2,std::string(125,'x'),false); Event e; check(c.poll(e,100).code==Code::MessageTooLarge); }
    { Fake f; Client c; opened(c,f); f.closed=true; Event e; check(c.poll(e).code==Code::Closed&&e.closeCode==1006); }
}
void handshakeAndOwnership() {
    Fake f; Client c; auto cfg=config(); cfg.allowInsecurePlaintext=false;
    check(c.connect(f,cfg).code==Code::InsecureTransport&&!f.closed);
    cfg=config(); cfg.host="x\r\nInjected: y"; check(c.connect(f,cfg).code==Code::InvalidArgument);
    cfg=config(); cfg.target="/#fragment"; check(c.connect(f,cfg).code==Code::InvalidArgument);
    cfg=config(); cfg.maxFrameBytes=124; check(c.connect(f,cfg).code==Code::InvalidArgument);
    cfg=config(); const std::array<std::string_view,2> duplicates{"chat","chat"}; cfg.protocols=duplicates;
    check(c.connect(f,cfg).code==Code::InvalidArgument);
    { Fake h; h.responseOverride="HTTP/1.1 200 OK\r\n\r\n"; Client x; check(x.connect(h,config()).code==Code::ProtocolError&&h.closed); }
    { Fake h; h.responseOverride=std::string(1024,'x'); Client x; check(x.connect(h,config()).code==Code::MessageTooLarge&&h.closed); }
    { Fake h; h.writeLimit=0; Client x; check(x.connect(h,config()).code==Code::Timeout&&h.closed); }
    { Fake h; Client x; auto settings=config(); settings.placement=grasp::Placement::RequireExternal;
      check(x.connect(h,settings).code==Code::NoMemory&&h.closed&&!x.connected()); }
    { Fake h; h.invalidCount=true; Client x; check(x.connect(h,config()).code==Code::TransportError&&h.closed); }
    { Fake h; Client x; opened(x,h); h.writeError=true; check(x.sendText("x").code==Code::TransportError&&h.closed); }
    { Fake h; Client x; opened(x,h); check(x.connect(h,config()).code==Code::InvalidState&&x.connected()); }
    { Fake h; { Client x; opened(x,h); } check(h.closed); }
    for(int i=0;i<128;++i) { Fake h; Client x; opened(x,h); x.disconnect(); check(h.closed&&x.state()==State::Disconnected); }
}
}
int main() {
    validFlow(); partials(); badFrames(); handshakeAndOwnership();
    std::printf("WEBSOCKET_CLIENT_OK checks=%zu ownership_cycles=128\n",checks);
}
