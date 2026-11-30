#include "websocket/Server.h"
#include <algorithm>
#include <array>
#include <cstring>

namespace websocket {
namespace {
Result failure(Code code,const char* message) noexcept { return Result::failure(code,message); }
char lower(char c) noexcept { return c>='A'&&c<='Z'?static_cast<char>(c+'a'-'A'):c; }
bool equalInsensitive(std::string_view a,std::string_view b) noexcept {
    if(a.size()!=b.size()) return false;
    for(std::size_t i=0;i<a.size();++i) if(lower(a[i])!=lower(b[i])) return false;
    return true;
}
bool tokenChar(char c) noexcept {
    return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||
        std::string_view("!#$%&'*+-.^_`|~").find(c)!=std::string_view::npos;
}
bool token(std::string_view value) noexcept {
    if(value.empty()) return false;
    for(char c:value) if(!tokenChar(c)) return false;
    return true;
}
bool visible(std::string_view value) noexcept {
    if(value.empty()) return false;
    for(unsigned char c:value) if(c<=32||c>=127) return false;
    return true;
}
bool hex(char c) noexcept { return (c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F'); }
bool ipv4(std::string_view value) noexcept {
    unsigned parts=0;
    for(;;) {
        const auto dot=value.find('.'); const auto item=value.substr(0,dot);
        if(item.empty()||item.size()>3||(item.size()>1&&item.front()=='0')) return false;
        unsigned number=0;
        for(char c:item) { if(c<'0'||c>'9') return false; number=number*10+static_cast<unsigned>(c-'0'); }
        if(number>255||++parts>4) return false;
        if(dot==std::string_view::npos) return parts==4;
        value.remove_prefix(dot+1);
    }
}
bool ipLiteral(std::string_view value) noexcept {
    if(value.empty()) return false;
    if(value.front()=='v'||value.front()=='V') {
        const auto dot=value.find('.');
        if(dot==std::string_view::npos||dot==1||dot+1==value.size()) return false;
        for(char c:value.substr(1,dot-1)) if(!hex(c)) return false;
        for(char c:value.substr(dot+1)) {
            if((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||
               std::string_view("-._~!$&'()*+,;=:").find(c)!=std::string_view::npos) continue;
            return false;
        }
        return true;
    }
    std::size_t pos=0; unsigned groups=0; bool compressed=false;
    if(value.starts_with("::")) { compressed=true; pos=2; }
    while(pos<value.size()) {
        const auto start=pos;
        while(pos<value.size()&&value[pos]!=':') ++pos;
        const auto part=value.substr(start,pos-start);
        if(part.find('.')!=std::string_view::npos) {
            if(pos!=value.size()||!ipv4(part)) return false;
            groups+=2; break;
        }
        if(part.empty()||part.size()>4) return false;
        for(char c:part) if(!hex(c)) return false;
        if(++groups>8) return false;
        if(pos==value.size()) break;
        if(pos+1<value.size()&&value[pos+1]==':') {
            if(compressed) return false;
            compressed=true;pos+=2;
        } else {
            if(++pos==value.size()) return false;
        }
    }
    return compressed?groups<8:groups==8;
}
bool authority(std::string_view value) noexcept {
    if(value.size()>300||!visible(value)||value.find_first_of("/@?#\\,;")!=std::string_view::npos) return false;
    std::string_view port;
    if(value.front()=='[') {
        const auto end=value.find(']');
        if(end==std::string_view::npos||end==1||value.find('[',1)!=std::string_view::npos||value.find(']',end+1)!=std::string_view::npos||
           !ipLiteral(value.substr(1,end-1))) return false;
        const auto after=value.substr(end+1);
        if(after.empty()) return true;
        if(after.front()!=':') return false;
        port=after.substr(1);
    } else {
        if(value.find_first_of("[]")!=std::string_view::npos) return false;
        const auto colon=value.find(':');
        const auto name=value.substr(0,colon);
        for(std::size_t i=0;i<name.size();++i) {
            const auto c=name[i];
            if((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||
               std::string_view("-._~!$&'()*+=").find(c)!=std::string_view::npos) continue;
            if(c=='%'&&i+2<name.size()&&hex(name[i+1])&&hex(name[i+2])) { i+=2; continue; }
            return false;
        }
        if(colon==std::string_view::npos) return true;
        if(colon==0||value.find(':',colon+1)!=std::string_view::npos) return false;
        port=value.substr(colon+1);
    }
    if(port.empty()||port.size()>5) return false;
    unsigned number=0;
    for(char c:port) { if(c<'0'||c>'9') return false; number=number*10+static_cast<unsigned>(c-'0'); }
    return number>0&&number<=65535;
}
std::string_view trim(std::string_view value) noexcept {
    while(!value.empty()&&(value.front()==' '||value.front()=='\t')) value.remove_prefix(1);
    while(!value.empty()&&(value.back()==' '||value.back()=='\t')) value.remove_suffix(1);
    return value;
}
bool fieldValue(std::string_view value) noexcept {
    for(unsigned char c:value) if((c<32&&c!='\t')||c>=127) return false;
    return true;
}
bool connectionTokens(std::string_view value) noexcept {
    bool upgrade=false;
    for(;;) {
        const auto comma=value.find(',');
        const auto item=trim(value.substr(0,comma));
        if(!token(item)) return false;
        if(equalInsensitive(item,"upgrade")) upgrade=true;
        if(comma==std::string_view::npos) return upgrade;
        value.remove_prefix(comma+1);
    }
}
bool versionNumber(std::string_view value) noexcept {
    if(value.empty()||value.size()>3||(value.size()>1&&value.front()=='0')) return false;
    unsigned number=0;
    for(char c:value) { if(c<'0'||c>'9') return false; number=number*10+static_cast<unsigned>(c-'0'); }
    return number<=255;
}
bool extensionOffers(std::string_view value) noexcept {
    // We negotiate no extension, but still enforce the offered-list grammar.
    std::size_t pos=0;
    const auto whitespace=[&]() { while(pos<value.size()&&(value[pos]==' '||value[pos]=='\t')) ++pos; };
    const auto takeToken=[&]() {
        const auto start=pos;
        while(pos<value.size()&&tokenChar(value[pos])) ++pos;
        return pos!=start;
    };
    for(;;) {
        whitespace();
        if(!takeToken()) return false;
        whitespace();
        while(pos<value.size()&&value[pos]==';') {
            ++pos; whitespace();
            if(!takeToken()) return false;
            whitespace();
            if(pos<value.size()&&value[pos]=='=') {
                ++pos; whitespace();
                if(pos<value.size()&&value[pos]=='"') {
                    ++pos; std::size_t characters=0;
                    while(pos<value.size()&&value[pos]!='"') {
                        char c=value[pos++];
                        if(c=='\\') { if(pos==value.size()) return false; c=value[pos++]; }
                        // RFC 6455 requires the unquoted value to be a token.
                        if(!tokenChar(c)) return false;
                        ++characters;
                    }
                    if(!characters||pos==value.size()) return false;
                    ++pos;
                } else if(!takeToken()) return false;
                whitespace();
            }
        }
        if(pos==value.size()) return true;
        if(value[pos++]!=',') return false;
    }
}
bool configValid(const ServerConfig& config) noexcept {
    if(config.target.empty()||config.target.front()!='/'||!visible(config.target)||config.target.find('#')!=std::string_view::npos) return false;
    if(!config.expectedHost.empty()&&!authority(config.expectedHost)) return false;
    if(config.allowedOrigins.size()>8||(config.allowAnyOrigin&&!config.allowedOrigins.empty())) return false;
    for(std::size_t i=0;i<config.allowedOrigins.size();++i) {
        if(config.allowedOrigins[i].size()>512||!visible(config.allowedOrigins[i])) return false;
        for(std::size_t j=0;j<i;++j) if(config.allowedOrigins[i]==config.allowedOrigins[j]) return false;
    }
    if(config.protocols.size()>8||(config.requireProtocol&&config.protocols.empty())) return false;
    for(std::size_t i=0;i<config.protocols.size();++i) {
        if(config.protocols[i].size()>127||!token(config.protocols[i])) return false;
        for(std::size_t j=0;j<i;++j) if(config.protocols[i]==config.protocols[j]) return false;
    }
    return config.maxFrameBytes>=125&&config.maxFrameBytes<=1024*1024&&
        config.maxMessageBytes>0&&config.maxMessageBytes<=16*1024*1024&&
        config.maxHeaderBytes>=256&&config.maxHeaderBytes<=65536&&config.timeoutMs>0;
}
std::uint32_t remaining(std::uint64_t deadline) noexcept {
    const auto now=monotonicMs();
    return now>=deadline?0:static_cast<std::uint32_t>(std::min<std::uint64_t>(deadline-now,UINT32_MAX));
}
std::string_view rejection(unsigned status) noexcept {
    switch(status) {
    case 403: return "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    case 404: return "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    case 408: return "HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    case 426: return "HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    case 431: return "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    case 503: return "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    default: return "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    }
}
}

Result Server::accept(Transport& transport,const ServerConfig& config) noexcept {
    if(accepting_||connection_.state_==State::Open||connection_.state_==State::Closing)
        return failure(Code::InvalidState,"server connection already active");
    if(!configValid(config)) { transport.close(); return failure(Code::InvalidArgument,"invalid server configuration"); }
    if(!transport.isSecure()&&!config.allowInsecurePlaintext) {
        transport.close(); return failure(Code::InsecureTransport,"plaintext server requires explicit opt-in");
    }
    accepting_=true;
    struct Finish { bool& active; ~Finish() noexcept { active=false; } } finish{accepting_};
    connection_.disconnect();
    connection_.transport_=&transport; connection_.serverSide_=true; connection_.timeoutMs_=config.timeoutMs;
    connection_.frameLimit_=config.maxFrameBytes; connection_.messageLimit_=config.maxMessageBytes;
    const auto reject=[&](unsigned status,Code code,const char* message) {
        // Errors get a small notification grace, not another full request wait.
        (void)connection_.writeAll(bytes(rejection(status)),monotonicMs()+std::min<std::uint32_t>(config.timeoutMs,100));
        connection_.disconnect();
        return failure(code,message);
    };
    grasp::Buffer http(config.maxHeaderBytes,config.placement);
    struct WipeHeaders {
        grasp::Buffer& buffer;
        ~WipeHeaders() noexcept {
            // Authorization callbacks may inspect cookies or bearer headers;
            // do not leave those temporary request bytes in a released block.
            auto* memory=static_cast<volatile std::uint8_t*>(buffer.data());
            for(std::size_t i=0;i<buffer.size();++i) memory[i]=0;
        }
    } wipe{http};
    if(http.empty()) return reject(503,Code::NoMemory,"server header buffer unavailable");
    const auto deadline=monotonicMs()+config.timeoutMs;
    auto* storage=http.data<char>(); std::size_t used=0;
    for(;;) {
        if(used==config.maxHeaderBytes) return reject(431,Code::MessageTooLarge,"HTTP request exceeds header limit");
        const auto io=transport.read({http.data<std::uint8_t>()+used,1},remaining(deadline));
        if(io.count>1) { connection_.disconnect(); return failure(Code::TransportError,"invalid transport read count"); }
        if(io.count) {
            const auto c=static_cast<unsigned char>(storage[used]);
            if((c<32&&c!='\r'&&c!='\n'&&c!='\t')||c==127||
               (c=='\n'&&(used==0||storage[used-1]!='\r'))||
               (used&&storage[used-1]=='\r'&&c!='\n'))
                return reject(400,Code::ProtocolError,"invalid HTTP request framing");
            ++used;
        }
        if(io.code==IoCode::Closed||io.code==IoCode::Error) {
            connection_.disconnect();
            return failure(io.code==IoCode::Closed?Code::Closed:Code::TransportError,"HTTP request stream failed");
        }
        if(used>=4&&std::memcmp(storage+used-4,"\r\n\r\n",4)==0) break;
        if(io.code==IoCode::Timeout||remaining(deadline)==0) return reject(408,Code::Timeout,"HTTP request timed out");
        if(io.count==0) { connection_.disconnect(); return failure(Code::TransportError,"HTTP request made no progress"); }
    }
    const std::string_view request(storage,used);
    const auto lineEnd=request.find("\r\n");
    const auto line=request.substr(0,lineEnd);
    if(!line.starts_with("GET ")||!line.ends_with(" HTTP/1.1")) return reject(400,Code::ProtocolError,"expected HTTP/1.1 GET Upgrade");
    const auto target=line.substr(4,line.size()-4-9);
    if(!visible(target)||target.front()!='/'||target.find('#')!=std::string_view::npos)
        return reject(400,Code::ProtocolError,"invalid request target");
    bool hostSeen=false,upgradeSeen=false,connectionSeen=false,keySeen=false,versionSeen=false;
    bool originSeen=false,protocolSeen=false,extensionSeen=false,lengthSeen=false;
    std::string_view host,origin,protocols,key,version;
    std::array<std::string_view,32> offered{}; std::size_t offeredCount=0;
    std::size_t pos=lineEnd+2;
    while(pos<request.size()) {
        const auto end=request.find("\r\n",pos);
        const auto header=request.substr(pos,end-pos); pos=end+2;
        if(header.empty()) break;
        const auto colon=header.find(':');
        if(colon==std::string_view::npos||!token(header.substr(0,colon))||!fieldValue(header.substr(colon+1)))
            return reject(400,Code::ProtocolError,"invalid HTTP header");
        const auto name=header.substr(0,colon),value=trim(header.substr(colon+1));
        if(equalInsensitive(name,"host")) {
            if(hostSeen||!authority(value)) return reject(400,Code::ProtocolError,"invalid Host header");
            hostSeen=true; host=value;
        } else if(equalInsensitive(name,"upgrade")) {
            if(upgradeSeen||!equalInsensitive(value,"websocket")) return reject(400,Code::ProtocolError,"invalid Upgrade header");
            upgradeSeen=true;
        } else if(equalInsensitive(name,"connection")) {
            if(connectionSeen||!connectionTokens(value)) return reject(400,Code::ProtocolError,"invalid Connection header");
            connectionSeen=true;
        } else if(equalInsensitive(name,"sec-websocket-key")) {
            if(keySeen) return reject(400,Code::ProtocolError,"duplicate WebSocket key");
            keySeen=true; key=value;
        } else if(equalInsensitive(name,"sec-websocket-version")) {
            if(versionSeen||!versionNumber(value)) return reject(400,Code::ProtocolError,"invalid WebSocket version header");
            versionSeen=true; version=value;
        } else if(equalInsensitive(name,"origin")) {
            if(originSeen||value.size()>512||!visible(value)) return reject(400,Code::ProtocolError,"invalid Origin header");
            originSeen=true; origin=value;
        } else if(equalInsensitive(name,"sec-websocket-protocol")) {
            if(protocolSeen) return reject(400,Code::ProtocolError,"duplicate protocol header");
            protocolSeen=true; protocols=value;
            auto rest=value;
            for(;;) {
                const auto comma=rest.find(','); const auto item=trim(rest.substr(0,comma));
                if(item.size()>127||!token(item)||offeredCount==offered.size())
                    return reject(400,Code::ProtocolError,"invalid offered protocols");
                for(std::size_t i=0;i<offeredCount;++i) if(offered[i]==item)
                    return reject(400,Code::ProtocolError,"duplicate offered protocol");
                offered[offeredCount++]=item;
                if(comma==std::string_view::npos) break;
                rest.remove_prefix(comma+1);
            }
        } else if(equalInsensitive(name,"sec-websocket-extensions")) {
            if(extensionSeen||!extensionOffers(value)) return reject(400,Code::ProtocolError,"invalid extension offers");
            extensionSeen=true;
        } else if(equalInsensitive(name,"content-length")) {
            if(lengthSeen||value!="0") return reject(400,Code::ProtocolError,"Upgrade request body unsupported");
            lengthSeen=true;
        } else if(equalInsensitive(name,"transfer-encoding")) {
            return reject(400,Code::ProtocolError,"Upgrade transfer coding unsupported");
        }
    }
    if(!hostSeen||!upgradeSeen||!connectionSeen||!keySeen||!versionSeen)
        return reject(400,Code::ProtocolError,"missing required Upgrade headers");
    std::array<char,28> accept{};
    if(!computeAccept(key,accept)) return reject(400,Code::ProtocolError,"invalid WebSocket key");
    if(version!="13") return reject(426,Code::Unsupported,"WebSocket version not supported");
    if(target!=config.target) return reject(404,Code::ProtocolError,"WebSocket resource not found");
    if(!config.expectedHost.empty()&&host!=config.expectedHost) return reject(403,Code::ProtocolError,"Host not allowed");
    bool originAllowed=!originSeen&&config.allowMissingOrigin;
    if(originSeen) {
        originAllowed=config.allowAnyOrigin;
        for(auto allowed:config.allowedOrigins) if(origin==allowed) originAllowed=true;
    }
    if(!originAllowed) return reject(403,Code::ProtocolError,"Origin not allowed");
    std::string_view selected;
    for(auto supported:config.protocols) {
        for(std::size_t i=0;i<offeredCount;++i) if(supported==offered[i]) { selected=supported; break; }
        if(!selected.empty()) break;
    }
    if(config.requireProtocol&&selected.empty()) return reject(400,Code::ProtocolError,"no common required protocol");
    const UpgradeRequest upgradeRequest{target,host,origin,protocols,request.substr(lineEnd+2)};
    if(config.authorize&&!config.authorize(config.authorizeContext,upgradeRequest))
        return reject(403,Code::ProtocolError,"application rejected Upgrade");
    connection_.frame_=grasp::Buffer(config.maxFrameBytes,config.placement);
    connection_.message_=grasp::Buffer(config.maxMessageBytes,config.placement);
    if(connection_.frame_.empty()||connection_.message_.empty()) return reject(503,Code::NoMemory,"server message buffers unavailable");
    if(!connection_.selected_.assign(selected)) return reject(503,Code::InvalidState,"selected protocol does not fit");
    used=0;
    const auto append=[&](std::string_view value) {
        if(value.size()>http.size()-used) return false;
        if(!value.empty()) std::memcpy(storage+used,value.data(),value.size());
        used+=value.size(); return true;
    };
    bool fit=append("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ")&&
        append({accept.data(),accept.size()})&&append("\r\n");
    if(fit&&!selected.empty()) fit=append("Sec-WebSocket-Protocol: ")&&append(selected)&&append("\r\n");
    fit=fit&&append("\r\n");
    if(!fit) return reject(503,Code::MessageTooLarge,"HTTP response exceeds header limit");
    const auto result=connection_.writeAll({http.data<std::uint8_t>(),used},deadline);
    if(!result) { connection_.disconnect(); return result; }
    connection_.state_=State::Open;
    return {};
}
} // namespace websocket
