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
std::size_t checks = 0;
#define CHECK(value) do { ++checks; if (!(value)) { std::fprintf(stderr,"client edge failed %s:%d: %s\n",__FILE__,__LINE__,#value);std::abort(); } } while(false)
struct Peer final : Transport {
    std::vector<std::uint8_t> input, output;
    std::size_t cursor{0}, budget{SIZE_MAX}, chunk{SIZE_MAX};
    bool upgraded{false}, closed{false}, timeoutWithProgress{false};
    IoResult read(MutableBytes destination,std::uint32_t) noexcept override {
        if (!upgraded) {
            const std::string request(output.begin(),output.end());
            CHECK(request.ends_with("\r\n\r\n"));
            constexpr std::string_view name="Sec-WebSocket-Key: ";
            const auto start=request.find(name); CHECK(start!=std::string::npos);
            const auto begin=start+name.size(), end=request.find("\r\n",begin);
            std::array<char,28> accept{}; CHECK(computeAccept(std::string_view(request).substr(begin,end-begin),accept));
            const auto response=std::string("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ")+std::string(accept.data(),accept.size())+"\r\n\r\n";
            input.insert(input.begin(),response.begin(),response.end()); upgraded=true;
        }
        const auto count=std::min({destination.size(),input.size()-cursor,budget,chunk});
        if (count) std::memcpy(destination.data(),input.data()+cursor,count);
        cursor+=count; if (budget!=SIZE_MAX) budget-=count;
        return {count && !timeoutWithProgress ? IoCode::Ok : IoCode::Timeout,count};
    }
    IoResult write(Bytes source,std::uint32_t) noexcept override {
        output.insert(output.end(),source.begin(),source.end());return {IoCode::Ok,source.size()};
    }
    void close() noexcept override { closed=true; }
    bool isSecure() const noexcept override { return false; }
    void frame(Opcode opcode,Bytes body,bool fin=true) {
        FrameHeader header;header.opcode=opcode;header.payloadLength=body.size();header.fin=fin;
        std::array<std::uint8_t,14> encoded{};std::size_t count=0;CHECK(encodeFrameHeader(header,encoded,count));
        input.insert(input.end(),encoded.begin(),encoded.begin()+static_cast<std::ptrdiff_t>(count));
        input.insert(input.end(),body.begin(),body.end());
    }
    void frame(Opcode opcode,std::string_view body,bool fin=true) { frame(opcode,bytes(body),fin); }
};
Config config() {
    Config value;value.host="localhost";value.allowInsecurePlaintext=true;
    value.maxFrameBytes=1024;value.maxMessageBytes=2048;value.maxHeaderBytes=1024;return value;
}
void open(Client& client,Peer& peer) { CHECK(client.connect(peer,config()));peer.output.clear(); }
struct Outbound { Opcode opcode;std::vector<std::uint8_t> body; };
std::vector<Outbound> decode(Bytes wire) {
    std::vector<Outbound> output;
    while (!wire.empty()) {
        FrameHeader header; CHECK(decodeFrameHeader(wire,header,4096));CHECK(header.masked);
        CHECK(wire.size()>=header.headerBytes+header.payloadLength);
        const auto body=wire.subspan(header.headerBytes,static_cast<std::size_t>(header.payloadLength));
        Outbound value{header.opcode,{body.begin(),body.end()}};applyMask(value.body,header.mask);
        output.push_back(std::move(value));wire=wire.subspan(header.headerBytes+static_cast<std::size_t>(header.payloadLength));
    }
    return output;
}
void transmitDuringPartialReceive() {
    for (auto opcode : {Opcode::Text,Opcode::Binary}) for (std::size_t split : {1U,2U,3U,7U,124U,125U,126U,255U,299U}) {
        Peer peer;Client client;open(client,peer);
        std::string original(300,'a');for (std::size_t i=0;i<original.size();++i) original[i]=static_cast<char>('a'+i%26);
        peer.frame(opcode,original);
        peer.budget=4+split; // 16-bit length header, then a partial payload.
        Event event;CHECK(client.poll(event,100).code==Code::Timeout);CHECK(event.type==EventType::None&&client.connected());
        const std::string outbound(700,'x');CHECK(client.sendText(outbound));CHECK(client.ping(bytes("probe")));
        const auto frames=decode(peer.output);CHECK(frames.size()==2);CHECK(text(frames[0].body)==outbound&&frames[1].opcode==Opcode::Ping);
        peer.budget=SIZE_MAX;CHECK(client.poll(event,100));
        CHECK(event.type==(opcode==Opcode::Text?EventType::Text:EventType::Binary));CHECK(text(event.payload)==original);
        // An event view remains valid across outbound operations and may itself
        // be sent. Only the next poll/lifecycle operation invalidates the view.
        peer.output.clear();const auto view=event.payload;
        CHECK(client.sendBinary(view));CHECK(text(view)==original);
        const auto echo=decode(peer.output);CHECK(echo.size()==1&&text(echo[0].body)==original);
    }
}
void fragmentedPongAndReply() {
    Peer peer;Client client;open(client,peer);
    const std::array<std::uint8_t,2> prefix{0xe2,0x82};
    const std::array<std::uint8_t,1> suffix{0xac};
    peer.frame(Opcode::Text,"price ",false);peer.frame(Opcode::Continuation,prefix,false);
    peer.frame(Opcode::Pong,"unprompted");
    peer.frame(Opcode::Ping,"probe");peer.frame(Opcode::Continuation,suffix,true);
    Event event;CHECK(client.poll(event,100));CHECK(event.type==EventType::Pong&&text(event.payload)=="unprompted");
    const auto pongView=event.payload;
    CHECK(client.sendText("outbound"));CHECK(text(pongView)=="unprompted");
    CHECK(client.poll(event,100));CHECK(event.type==EventType::Text&&text(event.payload)=="price \xe2\x82\xac");
    const auto output=decode(peer.output);CHECK(output.size()==2&&output[1].opcode==Opcode::Pong&&text(output[1].body)=="probe");
}
void timeoutProgressAndHeaderSplits() {
    for (std::size_t headerSplit : {1U,2U,3U}) {
        Peer peer;Client client;open(client,peer);peer.frame(Opcode::Binary,std::string(256,'z'));
        peer.budget=headerSplit;peer.chunk=1;peer.timeoutWithProgress=true;
        Event event;CHECK(client.poll(event,100).code==Code::Timeout&&client.connected());
        peer.budget=SIZE_MAX;
        Result result;std::size_t attempts=0;
        do { result=client.poll(event,100);CHECK(result||result.code==Code::Timeout);CHECK(++attempts<=300); } while(!result);
        CHECK(event.type==EventType::Binary&&text(event.payload)==std::string(256,'z'));
    }
}
void closingStillAnswersPing() {
    Peer peer;Client client;open(client,peer);CHECK(client.close(1000,"done"));
    peer.frame(Opcode::Ping,"before peer close");
    const std::array<std::uint8_t,2> status{3,232};peer.frame(Opcode::Close,status);
    Event event;CHECK(client.poll(event,100));CHECK(event.type==EventType::Closed&&event.closeCode==1000&&peer.closed);
    const auto sent=decode(peer.output);CHECK(sent.size()==2);CHECK(sent[0].opcode==Opcode::Close);
    CHECK(sent[1].opcode==Opcode::Pong&&text(sent[1].body)=="before peer close");
}
void closePayloadView() {
    Peer peer;Client client;open(client,peer);
    const std::array<std::uint8_t,6> status{3,232,'b','y','e','!'};peer.frame(Opcode::Close,status);
    Event event;CHECK(client.poll(event,100));CHECK(event.type==EventType::Closed&&event.closeCode==1000&&text(event.payload)=="bye!");
    const auto sent=decode(peer.output);CHECK(sent.size()==1&&sent[0].opcode==Opcode::Close&&sent[0].body==std::vector<std::uint8_t>(status.begin(),status.end()));
    CHECK(text(event.payload)=="bye!");
}
}
int main() {
    transmitDuringPartialReceive();fragmentedPongAndReply();timeoutProgressAndHeaderSplits();closingStillAnswersPing();closePayloadView();
    std::printf("WEBSOCKET_CLIENT_EDGES_OK checks=%zu partial_receive_send_cases=18\n",checks);
}
