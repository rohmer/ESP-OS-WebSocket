#include "websocket/Codec.h"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <string>
#include <vector>

using namespace websocket;
namespace {
std::uint64_t checks = 0;
#define CHECK(value) do { ++checks; if (!(value)) { std::fprintf(stderr, "codec check failed %s:%d: %s\n", __FILE__, __LINE__, #value); std::abort(); } } while (false)
std::uint32_t randomState = 0x16381f23;
std::uint32_t next() {
    randomState ^= randomState << 13U; randomState ^= randomState >> 17U; randomState ^= randomState << 5U;
    return randomState;
}
void headers() {
    const std::array<Opcode,6> opcodes{Opcode::Continuation,Opcode::Text,Opcode::Binary,Opcode::Close,Opcode::Ping,Opcode::Pong};
    const std::array<std::uint64_t,13> lengths{0,1,2,124,125,126,127,255,256,65535,65536,0xffffffffULL,0x7fffffffffffffffULL};
    for (auto opcode : opcodes) for (bool fin : {false,true}) for (bool masked : {false,true}) for (auto size : lengths) {
        FrameHeader h{fin,opcode,masked,size,{0x37,0xfa,0x21,0x3d},0};
        std::array<std::uint8_t,14> data{}; std::size_t written = 999;
        const auto result = encodeFrameHeader(h,data,written);
        const bool valid = static_cast<std::uint8_t>(opcode) < 8 || (fin && size <= 125);
        CHECK(static_cast<bool>(result) == valid);
        if (!valid) { CHECK(written == 0); continue; }
        CHECK(written == 2U + (size > 65535 ? 8U : size > 125 ? 2U : 0U) + (masked ? 4U : 0U));
        FrameHeader decoded;
        if (size <= std::numeric_limits<std::size_t>::max()) {
            CHECK(decodeFrameHeader({data.data(),written},decoded,std::numeric_limits<std::size_t>::max()));
            CHECK(decoded.fin == fin && decoded.opcode == opcode && decoded.masked == masked);
            CHECK(decoded.payloadLength == size && decoded.headerBytes == written);
            if (masked) CHECK(decoded.mask == h.mask);
        }
        for (std::size_t shortSize = 0; shortSize < written; ++shortSize) {
            CHECK(decodeFrameHeader({data.data(),shortSize},decoded,std::numeric_limits<std::size_t>::max()).code == Code::NeedMore);
            std::size_t out = 12;
            CHECK(encodeFrameHeader(h,{data.data(),shortSize},out).code == Code::MessageTooLarge);
            CHECK(out == 0);
        }
        if (size > 0 && size <= std::numeric_limits<std::size_t>::max())
            CHECK(decodeFrameHeader({data.data(),written},decoded,static_cast<std::size_t>(size - 1)).code == Code::MessageTooLarge);
    }
    for (unsigned opcode = 0; opcode < 16; ++opcode) {
        const auto value = static_cast<Opcode>(opcode);
        const bool known = std::find(opcodes.begin(),opcodes.end(),value) != opcodes.end();
        std::array<std::uint8_t,14> wire{static_cast<std::uint8_t>(0x80U|opcode),0};
        FrameHeader decoded;
        CHECK(static_cast<bool>(decodeFrameHeader(wire,decoded,100)) == known);
        FrameHeader h; h.opcode = value; std::size_t written = 10;
        CHECK(static_cast<bool>(encodeFrameHeader(h,wire,written)) == known);
    }
    for (auto first : {0x91U,0xa1U,0xc1U,0xf1U,0x09U,0x0aU,0x08U}) {
        const std::array<std::uint8_t,2> invalid{static_cast<std::uint8_t>(first),0}; FrameHeader h;
        CHECK(decodeFrameHeader(invalid,h,100).code == Code::ProtocolError);
    }
    const std::array<std::vector<std::uint8_t>,8> invalidLengths{{
        {0x82,126,0,125},{0x82,126,0,0},{0x82,127,0,0,0,0,0,0,0xff,0xff},
        {0x82,127,0x80,0,0,0,0,0,0,0},{0x89,126},{0x8a,127},{0x88,126},{0x82,127,0,0,0,0,0,0,0,0}}};
    for (const auto& wire : invalidLengths) { FrameHeader h; CHECK(decodeFrameHeader(wire,h,std::numeric_limits<std::size_t>::max()).code == Code::ProtocolError); }
    for (unsigned iteration = 0; iteration < 20000; ++iteration) {
        FrameHeader h{(next()&1U)!=0, static_cast<Opcode>(next()%3U), (next()&1U)!=0, next()%1048577U,
                      {static_cast<std::uint8_t>(next()),static_cast<std::uint8_t>(next()),static_cast<std::uint8_t>(next()),static_cast<std::uint8_t>(next())},0};
        std::array<std::uint8_t,14> wire{}; std::size_t count=0; FrameHeader decoded;
        CHECK(encodeFrameHeader(h,wire,count));
        CHECK(decodeFrameHeader({wire.data(),count},decoded,1048576));
        CHECK(decoded.payloadLength == h.payloadLength && decoded.fin == h.fin && decoded.masked == h.masked && decoded.opcode == h.opcode);
    }
    FrameHeader huge; huge.payloadLength=0x8000000000000000ULL;
    std::array<std::uint8_t,14> wire{}; std::size_t count=0;
    CHECK(encodeFrameHeader(huge,wire,count).code == Code::InvalidArgument);
}
void masks() {
    const std::array<std::uint8_t,4> key{0x37,0xfa,0x21,0x3d};
    std::array<std::uint8_t,5> hello{'H','e','l','l','o'};
    applyMask(hello,key);
    CHECK((hello == std::array<std::uint8_t,5>{0x7f,0x9f,0x4d,0x51,0x58}));
    applyMask(hello,key); CHECK(text(hello) == "Hello");
    for (std::uint64_t offset : {0ULL,1ULL,2ULL,3ULL,4ULL,0xffffffffULL,0xffffffffffffffffULL}) {
        std::array<std::uint8_t,257> data{}, original{};
        for (auto& b:data) b=static_cast<std::uint8_t>(next());
        original=data;
        applyMask(data,key,offset);
        for (std::size_t i=0;i<data.size();++i) CHECK(data[i] == (original[i] ^ key[((offset & 3U) + i)%4]));
        applyMask(data,key,offset); CHECK(data == original);
    }
    std::array<std::uint8_t,64> all{}, chunks{};
    for (std::size_t split=0;split<=all.size();++split) {
        all.fill(9); chunks=all; applyMask(all,key);
        applyMask({chunks.data(),split},key);
        applyMask({chunks.data()+split,chunks.size()-split},key,split);
        CHECK(all == chunks);
    }
}
void utf8() {
    // Every Unicode scalar value, fed one byte at a time. This also exercises
    // every legal leading/continuation boundary and cross-frame split.
    for (std::uint32_t scalar=0;scalar<=0x10ffffU;++scalar) {
        if (scalar>=0xd800U && scalar<=0xdfffU) continue;
        std::array<std::uint8_t,4> encoded{}; std::size_t count=0;
        if (scalar<0x80U) { encoded[0]=static_cast<std::uint8_t>(scalar);count=1; }
        else if (scalar<0x800U) { encoded[0]=static_cast<std::uint8_t>(0xc0U|(scalar>>6U));encoded[1]=static_cast<std::uint8_t>(0x80U|(scalar&63U));count=2; }
        else if (scalar<0x10000U) { encoded[0]=static_cast<std::uint8_t>(0xe0U|(scalar>>12U));encoded[1]=static_cast<std::uint8_t>(0x80U|((scalar>>6U)&63U));encoded[2]=static_cast<std::uint8_t>(0x80U|(scalar&63U));count=3; }
        else { encoded[0]=static_cast<std::uint8_t>(0xf0U|(scalar>>18U));encoded[1]=static_cast<std::uint8_t>(0x80U|((scalar>>12U)&63U));encoded[2]=static_cast<std::uint8_t>(0x80U|((scalar>>6U)&63U));encoded[3]=static_cast<std::uint8_t>(0x80U|(scalar&63U));count=4; }
        Utf8Validator validator;
        for (std::size_t i=0;i<count;++i) { CHECK(validator.consume({encoded.data()+i,1})); CHECK(validator.complete() == (i+1==count)); }
    }
    const std::array<std::vector<std::uint8_t>,17> bad{{{0x80},{0xbf},{0xc0,0x80},{0xc1,0xbf},{0xc2,0x20},{0xe0,0x80,0x80},
        {0xe0,0x9f,0xbf},{0xed,0xa0,0x80},{0xed,0xbf,0xbf},{0xf0,0x80,0x80,0x80},{0xf0,0x8f,0xbf,0xbf},
        {0xf4,0x90,0x80,0x80},{0xf5,0x80,0x80,0x80},{0xff},{0xfe},{0xf8,0x88,0x80,0x80,0x80},{0xe2,0xc2,0xa0}}};
    for (const auto& data:bad) {
        Utf8Validator validator; CHECK(!validator.consume(data)); CHECK(!validator.complete());
        CHECK(!validator.consume(bytes("hello"))); validator.reset(); CHECK(validator.consume(bytes("hello")) && validator.complete());
    }
    for (const auto& partial:std::array<std::vector<std::uint8_t>,6>{{{0xc2},{0xe0},{0xe2,0x82},{0xf0},{0xf0,0x90},{0xf0,0x90,0x80}}}) {
        Utf8Validator validator; CHECK(validator.consume(partial)); CHECK(!validator.complete());
    }
    Utf8Validator empty; CHECK(empty.consume({}) && empty.complete());
    for (std::uint32_t code=0;code<=65535U;++code) {
        const bool expected=code==1000 || code==1001 || code==1002 || code==1003 || (code>=1007 && code<=1014) || (code>=3000 && code<=4999);
        CHECK(validCloseCode(static_cast<std::uint16_t>(code)) == expected);
    }
}
std::string response(std::string_view extra={}) {
    return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"+std::string(extra)+"\r\n";
}
void handshake() {
    std::array<char,24> key{}; std::array<char,28> accept{};
    CHECK(createHandshakeKey(bytes("the sample nonce"),key));
    CHECK(std::string_view(key.data(),key.size()) == "dGhlIHNhbXBsZSBub25jZQ==");
    CHECK(computeAccept({key.data(),key.size()},accept));
    CHECK(std::string_view(accept.data(),accept.size()) == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    const std::array<std::pair<std::string_view,std::string_view>,4> oracle{{
        {"AAAAAAAAAAAAAAAAAAAAAA==","ICX+Yqv66kxgM0FcWaLWlFLwTAI="},
        {"AQEBAQEBAQEBAQEBAQEBAQ==","5tWd1XMQfqfRMZqGrwjPEgEvyeE="},
        {"f39/f39/f39/f39/f39/fw==","/J61+JeTK9+7A10DGA90OEN39is="},
        {"/////////////////////w==","XXpj4jYzLM2yUE0C7TIgMwTQh2g="}}};
    for (const auto& [input,expected]:oracle) { CHECK(computeAccept(input,accept)); CHECK(std::string_view(accept.data(),accept.size()) == expected); }
    CHECK(!createHandshakeKey(bytes("short"),key));
    CHECK(!createHandshakeKey(bytes("the sample nonce"),{key.data(),23}));
    CHECK(!computeAccept("short",accept));
    CHECK(!computeAccept("dGhlIHNhbXBsZSBub25jZQ==",{accept.data(),27}));
    CHECK(!computeAccept("dGhlIHNhbXBsZSBub25jZR==",accept));
    CHECK(!computeAccept("dGhlIHNhbXBsZSBub25jZ!==",accept));
    constexpr auto expected="s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    FixedString<127> selected;
    CHECK(validateUpgrade(response(),expected,{},selected)); CHECK(selected.view().empty());
    const std::array<std::string_view,2> protocols{"chat","superchat"};
    CHECK(validateUpgrade(response("Sec-WebSocket-Protocol: chat\r\n"),expected,protocols,selected)); CHECK(selected.view()=="chat");
    CHECK(validateUpgrade("HTTP/1.1 101 \r\nuPgRaDe:\tWebSocket \t\r\nConnection: keep-alive, uPgRaDe\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo= \t\r\n\r\n",expected,{},selected));
    CHECK(validateUpgrade(response("Connection: keep-alive\r\nSet-Cookie: a=b\r\nSet-Cookie: c=d\r\n"),expected,{},selected));
    const std::array<std::string_view,15> extras{
        "Upgrade: websocket\r\n","Upgrade: h2c\r\n","Sec-WebSocket-Accept: wrong\r\n",
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n","Sec-WebSocket-Protocol: chat\r\n",
        "Sec-WebSocket-Protocol:\r\n","Sec-WebSocket-Protocol: chat,superchat\r\n","Sec-WebSocket-Protocol: CHAT\r\n",
        "Sec-WebSocket-Extensions: permessage-deflate\r\n","X Header: bad\r\n","X-Header : bad\r\n",
        " Folded: bad\r\n","X: good\nInjected: yes\r\n","Connection: Upgrade,\r\n","Connection: Upgrade,,keep-alive\r\n"};
    for (auto extra:extras) {
        CHECK(selected.assign("old")); CHECK(!validateUpgrade(response(extra),expected,{},selected)); CHECK(selected.view().empty());
    }
    CHECK(!validateUpgrade(response("Sec-WebSocket-Protocol: chat\r\nSec-WebSocket-Protocol: chat\r\n"),expected,protocols,selected));
    for (auto needle: {"Upgrade: websocket\r\n","Connection: Upgrade\r\n","Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"}) {
        auto missing=response(); missing.erase(missing.find(needle),std::char_traits<char>::length(needle));
        CHECK(!validateUpgrade(missing,expected,{},selected));
    }
    for (auto status:{"HTTP/1.0 101 Switching Protocols","HTTP/1.1 200 OK","HTTP/1.1 1010 Fake","HTTP/1.1 101","HTTP/2 101 Switching Protocols"}) {
        auto invalid=response();invalid.replace(0,invalid.find("\r\n"),status);CHECK(!validateUpgrade(invalid,expected,{},selected));
    }
    auto valid=response();
    for (std::size_t size=0;size<valid.size();++size) CHECK(!validateUpgrade(std::string_view(valid).substr(0,size),expected,{},selected));
    CHECK(!validateUpgrade(valid+"\r\n",expected,{},selected));
    CHECK(!validateUpgrade(valid+"frame\r\n\r\n",expected,{},selected));
    CHECK(!validateUpgrade(valid,"wrong",{},selected));
    for (unsigned byte=0;byte<32;++byte) if (byte!=9) {
        std::string extra="X: value"; extra.push_back(static_cast<char>(byte));extra+="\r\n";
        CHECK(!validateUpgrade(response(extra),expected,{},selected));
    }
    CHECK(!validateUpgrade(response("X: \x7f\r\n"),expected,{},selected));
    std::string oversized(128,'a'); const std::array<std::string_view,1> overOffers{oversized};
    CHECK(!validateUpgrade(response("Sec-WebSocket-Protocol: "+oversized+"\r\n"),expected,overOffers,selected));
}
} // namespace
int main() {
    headers(); masks(); utf8(); handshake();
    std::printf("WEBSOCKET_CODEC_OK checks=%llu scalar_values=1112064 randomized_headers=20000\n",static_cast<unsigned long long>(checks));
}
