#include <WebSocket.h>
#include <algorithm>
#include <cstring>

namespace websocket {
namespace {
Result error(Code code, const char* message) noexcept { return Result::failure(code,message); }
std::uint64_t deadlineAfter(std::uint32_t timeout) noexcept { return monotonicMs()+timeout; }
std::uint32_t remaining(std::uint64_t deadline) noexcept {
    const auto now=monotonicMs();
    return now>=deadline ? 0 : static_cast<std::uint32_t>(std::min<std::uint64_t>(deadline-now, UINT32_MAX));
}
bool token(std::string_view value) noexcept {
    if(value.empty()) return false;
    for(unsigned char c:value) {
        if((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')) continue;
        if(std::string_view("!#$%&'*+-.^_`|~").find(static_cast<char>(c))==std::string_view::npos) return false;
    }
    return true;
}
bool visible(std::string_view value) noexcept {
    for(unsigned char c:value) if(c<=32 || c>=127) return false;
    return true;
}
bool fieldValue(std::string_view value) noexcept {
    for(unsigned char c:value) if(c<32 || c>=127) return false;
    return true;
}
bool validConfig(const Config& c) noexcept {
    if(c.host.empty()||c.host.size()>300||!visible(c.host)||c.host.find_first_of("/@?#\\")!=std::string_view::npos) return false;
    if(c.target.empty()||c.target.front()!='/'||!visible(c.target)||c.target.find('#')!=std::string_view::npos) return false;
    if(c.origin.size()>512||!fieldValue(c.origin)||c.protocols.size()>8) return false;
    for(std::size_t i=0;i<c.protocols.size();++i) {
        if(c.protocols[i].size()>127||!token(c.protocols[i])) return false;
        for(std::size_t j=0;j<i;++j) if(c.protocols[j]==c.protocols[i]) return false;
    }
    return c.maxFrameBytes>=125 && c.maxFrameBytes<=1024*1024 &&
           c.maxMessageBytes>0 && c.maxMessageBytes<=16*1024*1024 &&
           c.maxHeaderBytes>=256 && c.maxHeaderBytes<=65536 && c.timeoutMs>0;
}
}

void Client::disconnect() noexcept {
    if(transport_) transport_->close();
    transport_=nullptr; frame_.reset(); message_.reset();
    state_=State::Disconnected; frameLimit_=messageLimit_=messageSize_=0;
    headerHave_=payloadHave_=0; headerReady_=fragmented_=closeSent_=false;
    serverSide_=false;
    incoming_={}; utf8_.reset(); selected_.clear();
}

Result Client::writeAll(Bytes data, std::uint64_t deadline) noexcept {
    while(!data.empty()) {
        const auto io=transport_->write(data,remaining(deadline));
        if(io.count>data.size()) return error(Code::TransportError,"invalid transport write count");
        data=data.subspan(io.count);
        if(io.code==IoCode::Closed) return error(Code::Closed,"stream closed during write");
        if(io.code==IoCode::Error) return error(Code::TransportError,"stream write failed");
        if(data.empty()) return {};
        if(io.code==IoCode::Timeout||remaining(deadline)==0) return error(Code::Timeout,"stream write timed out");
        if(io.count==0) return error(Code::TransportError,"stream made no write progress");
    }
    return {};
}

Result Client::connect(Transport& transport,const Config& config) noexcept {
    if(state_==State::Open||state_==State::Closing) return error(Code::InvalidState,"client already connected");
    if(!validConfig(config)) return error(Code::InvalidArgument,"invalid WebSocket configuration");
    if(!transport.isSecure()&&!config.allowInsecurePlaintext) return error(Code::InsecureTransport,"plaintext requires explicit opt-in");
    disconnect();
    transport_=&transport; timeoutMs_=config.timeoutMs;
    frameLimit_=config.maxFrameBytes; messageLimit_=config.maxMessageBytes;
    frame_=grasp::Buffer(frameLimit_,config.placement);
    message_=grasp::Buffer(messageLimit_,config.placement);
    grasp::Buffer http(config.maxHeaderBytes,config.placement);
    if(frame_.empty()||message_.empty()||http.empty()) {
        disconnect(); return error(Code::NoMemory,"WebSocket buffers unavailable");
    }
    std::array<std::uint8_t,16> nonce{};
    auto result=randomBytes(nonce);
    if(!result) { disconnect(); return result; }
    std::array<char,24> key{}; std::array<char,28> accept{};
    result=createHandshakeKey(nonce,key);
    if(result) result=computeAccept({key.data(),key.size()},accept);
    if(!result) { disconnect(); return result; }
    auto* storage=http.data<char>(); std::size_t used=0;
    const auto append=[&](std::string_view value) {
        if(value.size()>http.size()-used) return false;
        if(!value.empty()) std::memcpy(storage+used,value.data(),value.size());
        used+=value.size(); return true;
    };
    bool fit=append("GET ")&&append(config.target)&&append(" HTTP/1.1\r\nHost: ")&&append(config.host)&&
        append("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ")&&
        append({key.data(),key.size()})&&append("\r\nSec-WebSocket-Version: 13\r\n");
    if(fit&&!config.origin.empty()) fit=append("Origin: ")&&append(config.origin)&&append("\r\n");
    if(fit&&!config.protocols.empty()) {
        fit=append("Sec-WebSocket-Protocol: ");
        for(std::size_t i=0;i<config.protocols.size()&&fit;++i) fit=(i==0||append(", "))&&append(config.protocols[i]);
        fit=fit&&append("\r\n");
    }
    fit=fit&&append("\r\n");
    if(!fit) { disconnect(); return error(Code::MessageTooLarge,"HTTP request exceeds header limit"); }
    const auto deadline=deadlineAfter(timeoutMs_);
    result=writeAll({http.data<std::uint8_t>(),used},deadline);
    if(!result) { disconnect(); return result; }
    // Reading only the HTTP header leaves a coalesced first WebSocket frame in
    // the stream, rather than silently consuming it during Upgrade.
    used=0;
    for(;;) {
        if(used==http.size()) { disconnect(); return error(Code::MessageTooLarge,"HTTP response exceeds header limit"); }
        const auto io=transport_->read({http.data<std::uint8_t>()+used,1},remaining(deadline));
        if(io.count>1) { disconnect(); return error(Code::TransportError,"invalid transport read count"); }
        used+=io.count;
        if(io.code==IoCode::Closed||io.code==IoCode::Error) {
            disconnect(); return error(io.code==IoCode::Closed?Code::Closed:Code::TransportError,"HTTP response stream failed");
        }
        if(used>=4&&std::memcmp(storage+used-4,"\r\n\r\n",4)==0) break;
        if(io.code==IoCode::Timeout||remaining(deadline)==0) {
            disconnect(); return error(Code::Timeout,"HTTP Upgrade timed out");
        }
        if(io.count==0) { disconnect(); return error(Code::TransportError,"HTTP response made no progress"); }
    }
    result=validateUpgrade({storage,used},{accept.data(),accept.size()},config.protocols,selected_);
    if(!result) { disconnect(); return result; }
    state_=State::Open; return {};
}

Result Client::sendFrame(Opcode opcode,Bytes payload,bool fin,std::uint64_t deadline) noexcept {
    if(payload.size()>frameLimit_) return error(Code::MessageTooLarge,"frame exceeds configured limit");
    FrameHeader h; h.opcode=opcode; h.fin=fin; h.masked=!serverSide_; h.payloadLength=payload.size();
    auto result=serverSide_ ? Result::success() : randomBytes(h.mask);
    if(!result) return result;
    std::array<std::uint8_t,14> header{}; std::size_t written=0;
    result=encodeFrameHeader(h,header,written);
    if(!result) return result;
    result=writeAll({header.data(),written},deadline);
    // Separate bounded transmit scratch preserves a partly received frame when
    // the application sends between polls, and never mutates the caller's view.
    std::array<std::uint8_t,256> scratch{};
    std::size_t offset=0;
    while(result&&offset<payload.size()) {
        if(offset&&remaining(deadline)==0) return error(Code::Timeout,"frame write deadline reached");
        const auto count=std::min(scratch.size(),payload.size()-offset);
        std::memcpy(scratch.data(),payload.data()+offset,count);
        MutableBytes encoded{scratch.data(),count};
        if(h.masked) applyMask(encoded,h.mask,offset);
        result=writeAll(encoded,deadline); offset+=count;
    }
    return result;
}

Result Client::fail(Code code,const char* message,std::uint16_t closeCode) noexcept {
    if(transport_) {
        if(closeCode&&!closeSent_&&(state_==State::Open||state_==State::Closing)) {
            const std::array<std::uint8_t,2> body{static_cast<std::uint8_t>(closeCode>>8),static_cast<std::uint8_t>(closeCode)};
            (void)sendFrame(Opcode::Close,body,true,deadlineAfter(std::min<std::uint32_t>(timeoutMs_,100)));
        }
        transport_->close(); transport_=nullptr;
    }
    state_=State::Closed; fragmented_=false;
    return error(code,message);
}

Result Client::sendBinary(Bytes value) noexcept {
    if(!connected()) return error(Code::NotConnected,"WebSocket is not open");
    if(value.size()>messageLimit_) return error(Code::MessageTooLarge,"message exceeds configured limit");
    const auto deadline=deadlineAfter(timeoutMs_); std::size_t offset=0;
    do {
        if(offset&&remaining(deadline)==0) return fail(Code::Timeout,"message write deadline reached",0);
        const auto count=std::min(frameLimit_,value.size()-offset);
        const auto result=sendFrame(offset?Opcode::Continuation:Opcode::Binary,value.subspan(offset,count),offset+count==value.size(),deadline);
        if(!result) return fail(result.code,result.message,0);
        offset+=count;
    } while(offset<value.size());
    return {};
}
Result Client::sendText(std::string_view value) noexcept {
    if(!connected()) return error(Code::NotConnected,"WebSocket is not open");
    if(value.size()>messageLimit_) return error(Code::MessageTooLarge,"message exceeds configured limit");
    Utf8Validator utf8; if(!utf8.consume(bytes(value))||!utf8.complete()) return error(Code::InvalidArgument,"text is not valid UTF-8");
    const auto deadline=deadlineAfter(timeoutMs_); std::size_t offset=0;
    do {
        if(offset&&remaining(deadline)==0) return fail(Code::Timeout,"message write deadline reached",0);
        const auto count=std::min(frameLimit_,value.size()-offset);
        const auto result=sendFrame(offset?Opcode::Continuation:Opcode::Text,bytes(value).subspan(offset,count),offset+count==value.size(),deadline);
        if(!result) return fail(result.code,result.message,0);
        offset+=count;
    } while(offset<value.size());
    return {};
}
Result Client::ping(Bytes value) noexcept {
    if(!connected()) return error(Code::NotConnected,"WebSocket is not open");
    if(value.size()>125) return error(Code::InvalidArgument,"ping exceeds 125 bytes");
    auto result=sendFrame(Opcode::Ping,value,true,deadlineAfter(timeoutMs_));
    return result?result:fail(result.code,result.message,0);
}
Result Client::close(std::uint16_t code,std::string_view reason) noexcept {
    if(state_==State::Closing) return {};
    if(!connected()) return error(Code::NotConnected,"WebSocket is not open");
    Utf8Validator utf8;
    if(!validCloseCode(code)||reason.size()>123||!utf8.consume(bytes(reason))||!utf8.complete()) return error(Code::InvalidArgument,"invalid close code or reason");
    std::array<std::uint8_t,125> payload{};
    payload[0]=static_cast<std::uint8_t>(code>>8); payload[1]=static_cast<std::uint8_t>(code);
    if(!reason.empty()) std::memcpy(payload.data()+2,reason.data(),reason.size());
    auto result=sendFrame(Opcode::Close,{payload.data(),reason.size()+2},true,deadlineAfter(timeoutMs_));
    if(!result) return fail(result.code,result.message,0);
    closeSent_=true; state_=State::Closing; return {};
}

Result Client::poll(Event& output,std::uint32_t timeoutMs) noexcept {
    output={};
    if(state_!=State::Open&&state_!=State::Closing) return error(Code::NotConnected,"WebSocket is not open");
    const auto deadline=deadlineAfter(timeoutMs);
    // Bound service work even when a peer streams control frames continuously.
    for(std::size_t frames=0;frames<32;++frames) {
        while(!headerReady_) {
            std::size_t needed=2;
            if(headerHave_>=2) {
                const auto length=header_[1]&127;
                needed+=length==126?2:length==127?8:0;
                if(header_[1]&128) needed+=4;
            }
            if(headerHave_<needed) {
                MutableBytes target{header_.data()+headerHave_,needed-headerHave_};
                const auto io=transport_->read(target,remaining(deadline));
                if(io.count>target.size()) return fail(Code::TransportError,"invalid stream read count",0);
                headerHave_+=io.count;
                if(io.code==IoCode::Closed) {
                    output.type=EventType::Closed; output.closeCode=1006;
                    return fail(Code::Closed,"stream ended without close handshake",0);
                }
                if(io.code==IoCode::Error) return fail(Code::TransportError,"stream read failed",0);
                if(headerHave_<needed) {
                    if(io.code==IoCode::Timeout||remaining(deadline)==0) return error(Code::Timeout,"frame header incomplete");
                    if(io.count==0) return fail(Code::TransportError,"stream made no read progress",0);
                    continue;
                }
            }
            const auto result=decodeFrameHeader({header_.data(),headerHave_},incoming_,frameLimit_);
            if(result.code==Code::NeedMore) continue;
            if(!result) return fail(result.code,result.message,result.code==Code::MessageTooLarge?1009:1002);
            if(incoming_.masked!=serverSide_) return fail(Code::ProtocolError,
                serverSide_?"client frames must be masked":"server frames must not be masked");
            headerReady_=true; payloadHave_=0;
        }
        while(payloadHave_<incoming_.payloadLength) {
            MutableBytes target{frame_.data<std::uint8_t>()+payloadHave_,static_cast<std::size_t>(incoming_.payloadLength)-payloadHave_};
            const auto io=transport_->read(target,remaining(deadline));
            if(io.count>target.size()) return fail(Code::TransportError,"invalid stream read count",0);
            payloadHave_+=io.count;
            if(io.code==IoCode::Closed) { output.type=EventType::Closed; output.closeCode=1006; return fail(Code::Closed,"stream ended inside frame",0); }
            if(io.code==IoCode::Error) return fail(Code::TransportError,"stream read failed",0);
            if(payloadHave_<incoming_.payloadLength) {
                if(io.code==IoCode::Timeout||remaining(deadline)==0) return error(Code::Timeout,"frame payload incomplete");
                if(io.count==0) return fail(Code::TransportError,"stream made no read progress",0);
            }
        }
        if(incoming_.masked) applyMask({frame_.data<std::uint8_t>(),payloadHave_},incoming_.mask);
        const Bytes payload{frame_.data<std::uint8_t>(),payloadHave_};
        const auto opcode=incoming_.opcode; const bool fin=incoming_.fin;
        headerHave_=payloadHave_=0; headerReady_=false;
        if(opcode==Opcode::Ping) {
            const auto result=sendFrame(Opcode::Pong,payload,true,deadline);
            if(!result) return fail(result.code,result.message,0);
        } else if(opcode==Opcode::Pong) {
            if(!payload.empty()) std::memcpy(control_.data(),payload.data(),payload.size());
            output={EventType::Pong,{control_.data(),payload.size()},0}; return {};
        } else if(opcode==Opcode::Close) {
            if(payload.size()==1) return fail(Code::ProtocolError,"one-byte close payload");
            std::uint16_t code=1005;
            if(!payload.empty()) {
                code=static_cast<std::uint16_t>((payload[0]<<8)|payload[1]);
                if(!validCloseCode(code)) return fail(Code::ProtocolError,"invalid close status");
                Utf8Validator check;
                if(!check.consume(payload.subspan(2))||!check.complete()) return fail(Code::ProtocolError,"invalid close UTF-8",1007);
            }
            if(!payload.empty()) std::memcpy(control_.data(),payload.data(),payload.size());
            if(!closeSent_) {
                const auto result=sendFrame(Opcode::Close,payload,true,deadline);
                if(!result) return fail(result.code,result.message,0);
            }
            transport_->close(); transport_=nullptr; state_=State::Closed; fragmented_=false;
            output={EventType::Closed,{control_.data()+(payload.empty()?0:2),payload.empty()?0:payload.size()-2},code};
            return {};
        } else {
            if(opcode==Opcode::Continuation) {
                if(!fragmented_) return fail(Code::ProtocolError,"unexpected continuation");
            } else {
                if(fragmented_) return fail(Code::ProtocolError,"new message inside fragmented message");
                messageSize_=0; utf8_.reset(); messageOpcode_=opcode;
            }
            if(payload.size()>messageLimit_-messageSize_) return fail(Code::MessageTooLarge,"message exceeds configured limit",1009);
            if(messageOpcode_==Opcode::Text&&!utf8_.consume(payload)) return fail(Code::ProtocolError,"invalid text UTF-8",1007);
            if(!payload.empty()) std::memcpy(message_.data<std::uint8_t>()+messageSize_,payload.data(),payload.size());
            messageSize_+=payload.size(); fragmented_=!fin;
            if(fin) {
                if(messageOpcode_==Opcode::Text&&!utf8_.complete()) return fail(Code::ProtocolError,"incomplete text UTF-8",1007);
                if(state_==State::Open) {
                    output={messageOpcode_==Opcode::Text?EventType::Text:EventType::Binary,{message_.data<std::uint8_t>(),messageSize_},0};
                    return {};
                }
            }
        }
        if(timeoutMs&&remaining(deadline)==0) return error(Code::Timeout,"poll deadline reached");
    }
    return error(Code::Timeout,"poll frame budget reached");
}
} // namespace websocket
