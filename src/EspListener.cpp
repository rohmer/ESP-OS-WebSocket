#include "websocket/SocketListener.h"
#if defined(ESP_PLATFORM)
#include "esp_tls.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#if CONFIG_ESP_TLS_USING_MBEDTLS && CONFIG_MBEDTLS_TLS_SERVER
#include "mbedtls/pk.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"
#endif

namespace websocket {
namespace {
bool validPemView(std::string_view value) noexcept {
    if(value.ends_with('\0'))value.remove_suffix(1);
    return !value.empty()&&value.find('\0')==std::string_view::npos;
}
void wipe(grasp::Buffer& value) noexcept {
    auto* pointer=static_cast<volatile unsigned char*>(value.data());
    for(std::size_t i=0;i<value.size();++i)pointer[i]=0;
    value.reset();
}
bool nonblocking(int socket) noexcept {
    const auto flags=fcntl(socket,F_GETFL,0);
    return flags>=0&&fcntl(socket,F_SETFL,flags|O_NONBLOCK)==0;
}
bool retry(int value) noexcept {return value==EAGAIN||value==EWOULDBLOCK||value==EINTR;}
enum class Ready {Yes,Timeout,Error};
Ready waitSocket(int socket,bool write,std::uint64_t deadline) noexcept {
    if(socket<0||socket>=FD_SETSIZE)return Ready::Error;
    for(;;) {
        fd_set readSet,writeSet,errorSet;FD_ZERO(&readSet);FD_ZERO(&writeSet);FD_ZERO(&errorSet);
        FD_SET(socket,write?&writeSet:&readSet);FD_SET(socket,&errorSet);
        const auto now=monotonicMs();const auto left=now>=deadline?0:deadline-now;
        timeval timeout{static_cast<time_t>(left/1000),static_cast<suseconds_t>((left%1000)*1000)};
        const auto result=select(socket+1,&readSet,&writeSet,&errorSet,&timeout);
        if(result>0)return Ready::Yes;
        if(result==0)return Ready::Timeout;
        if(errno!=EINTR)return Ready::Error;
        if(monotonicMs()>=deadline)return Ready::Timeout;
    }
}
bool copyPem(grasp::Buffer& output,std::string_view input) noexcept {
    if(input.ends_with('\0'))input.remove_suffix(1);
    if(input.empty()||input.find('\0')!=std::string_view::npos)return false;
    output=grasp::Buffer(input.size()+1,grasp::Placement::Internal);
    if(output.empty())return false;
    std::memcpy(output.data(),input.data(),input.size());output.data<char>()[input.size()]='\0';return true;
}
}
struct AcceptedTransportImpl {
    int socket{-1};esp_tls_t* tls{nullptr};bool tlsOwnsSocket{false},connected{false},secure{false};
    grasp::Buffer certificate,key;
    esp_tls_cfg_server_t config{};
    ~AcceptedTransportImpl() noexcept {release();}
    void release() noexcept {
        if(tls){(void)esp_tls_conn_destroy(tls);tls=nullptr;if(tlsOwnsSocket)socket=-1;}
        if(socket>=0)(void)::close(socket);
        socket=-1;tlsOwnsSocket=false;connected=secure=false;
        config={};certificate.reset();wipe(key);
    }
};
struct SocketListenerImpl {
    int socket{-1};std::uint16_t port{0};bool secure{false};std::uint32_t handshakeTimeoutMs{5000};
    grasp::Buffer certificate,key;
    ~SocketListenerImpl() noexcept {release();}
    void release() noexcept {
        if(socket>=0)(void)::close(socket);
        socket=-1;port=0;secure=false;certificate.reset();wipe(key);
    }
};
AcceptedTransport::AcceptedTransport() noexcept:impl_(grasp::makeUnique<AcceptedTransportImpl>(grasp::Placement::Internal)){}
AcceptedTransport::~AcceptedTransport() noexcept=default;
AcceptedTransport::AcceptedTransport(AcceptedTransport&&) noexcept=default;
AcceptedTransport& AcceptedTransport::operator=(AcceptedTransport&&) noexcept=default;
void AcceptedTransport::close() noexcept {if(impl_)impl_->release();}
bool AcceptedTransport::connected() const noexcept {return impl_&&impl_->connected;}
bool AcceptedTransport::isSecure() const noexcept {return connected()&&impl_->secure;}
SocketListener::SocketListener() noexcept:impl_(grasp::makeUnique<SocketListenerImpl>(grasp::Placement::Internal)){}
SocketListener::~SocketListener() noexcept=default;
SocketListener::SocketListener(SocketListener&&) noexcept=default;
SocketListener& SocketListener::operator=(SocketListener&&) noexcept=default;
void SocketListener::close() noexcept {if(impl_)impl_->release();}
bool SocketListener::isOpen() const noexcept {return impl_&&impl_->socket>=0;}
std::uint16_t SocketListener::localPort() const noexcept {return isOpen()?impl_->port:0;}
bool SocketListener::tlsAvailable() noexcept {
#if CONFIG_ESP_TLS_USING_MBEDTLS && CONFIG_MBEDTLS_TLS_SERVER
    return true;
#else
    return false;
#endif
}
Result SocketListener::open(const ListenerOptions& options) noexcept {
    close();
    if(!impl_)impl_=grasp::makeUnique<SocketListenerImpl>(grasp::Placement::Internal);
    if(!impl_)return Result::failure(Code::NoMemory,"listener allocation failed");
    if(options.bindAddress.empty()||options.bindAddress.size()>253||options.bindAddress.find('\0')!=std::string_view::npos||
       !options.backlog||options.backlog>64||!options.handshakeTimeoutMs||
       options.certificatePem.size()>65536||options.privateKeyPem.size()>65536||
       (options.secure&&(!validPemView(options.certificatePem)||!validPemView(options.privateKeyPem)))||
       (!options.secure&&(!options.certificatePem.empty()||!options.privateKeyPem.empty())))
        return Result::failure(Code::InvalidArgument,"invalid listener address, limits or credentials");
    if(options.secure&&!tlsAvailable())return Result::failure(Code::Unsupported,"SDK Mbed TLS server mode is disabled");
    if(options.secure) {
        if(!copyPem(impl_->certificate,options.certificatePem)||!copyPem(impl_->key,options.privateKeyPem)) {
            close();return Result::failure(Code::NoMemory,"server certificate or key copy failed");
        }
#if CONFIG_ESP_TLS_USING_MBEDTLS && CONFIG_MBEDTLS_TLS_SERVER
        mbedtls_x509_crt certificate;mbedtls_x509_crt_init(&certificate);
        mbedtls_pk_context key;mbedtls_pk_init(&key);
        const bool ready=psa_crypto_init()==PSA_SUCCESS&&
            mbedtls_x509_crt_parse(&certificate,impl_->certificate.data<unsigned char>(),impl_->certificate.size())==0&&
            mbedtls_pk_parse_key(&key,impl_->key.data<unsigned char>(),impl_->key.size(),nullptr,0)==0&&
            mbedtls_pk_check_pair(&certificate.pk,&key)==0;
        mbedtls_pk_free(&key);mbedtls_x509_crt_free(&certificate);
        if(!ready){close();return Result::failure(Code::TlsError,"invalid server certificate or key");}
#endif
    }
    std::array<char,254> address{};std::memcpy(address.data(),options.bindAddress.data(),options.bindAddress.size());
    std::array<char,6> service{};(void)std::snprintf(service.data(),service.size(),"%u",static_cast<unsigned>(options.port));
    addrinfo hints{};hints.ai_family=AF_UNSPEC;hints.ai_socktype=SOCK_STREAM;hints.ai_protocol=IPPROTO_TCP;hints.ai_flags=AI_PASSIVE|AI_NUMERICHOST;
    addrinfo* candidates=nullptr;
    if(getaddrinfo(address.data(),service.data(),&hints,&candidates)!=0){close();return Result::failure(Code::InvalidArgument,"bind address must be numeric");}
    for(auto* candidate=candidates;candidate;candidate=candidate->ai_next) {
        const int socket=::socket(candidate->ai_family,candidate->ai_socktype,candidate->ai_protocol);
        if(socket<0)continue;
        int enabled=1;(void)setsockopt(socket,SOL_SOCKET,SO_REUSEADDR,&enabled,sizeof(enabled));
        if(socket<FD_SETSIZE&&nonblocking(socket)&&::bind(socket,candidate->ai_addr,candidate->ai_addrlen)==0&&::listen(socket,options.backlog)==0){impl_->socket=socket;break;}
        (void)::close(socket);
    }
    freeaddrinfo(candidates);
    if(impl_->socket<0){close();return Result::failure(Code::TransportError,"cannot bind or listen");}
    sockaddr_storage bound{};socklen_t length=sizeof(bound);
    if(getsockname(impl_->socket,reinterpret_cast<sockaddr*>(&bound),&length)!=0){close();return Result::failure(Code::TransportError,"cannot inspect listener port");}
    impl_->port=ntohs(bound.ss_family==AF_INET?reinterpret_cast<const sockaddr_in*>(&bound)->sin_port:reinterpret_cast<const sockaddr_in6*>(&bound)->sin6_port);
    impl_->secure=options.secure;impl_->handshakeTimeoutMs=options.handshakeTimeoutMs;return {};
}
Result SocketListener::accept(AcceptedTransport& output,std::uint32_t timeoutMs) noexcept {
    if(!isOpen())return Result::failure(Code::NotConnected,"listener is closed");
    if(output.connected())return Result::failure(Code::InvalidState,"accepted transport already connected");
    if(!output.impl_)output.impl_=grasp::makeUnique<AcceptedTransportImpl>(grasp::Placement::Internal);
    if(!output.impl_)return Result::failure(Code::NoMemory,"accepted transport allocation failed");
    output.close();const auto deadline=monotonicMs()+timeoutMs;
    int peer=-1;
    for(;;) {
        peer=::accept(impl_->socket,nullptr,nullptr);
        if(peer>=0)break;
        if(!retry(errno))return Result::failure(Code::TransportError,"socket accept failed");
        const auto ready=waitSocket(impl_->socket,false,deadline);
        if(ready!=Ready::Yes)return Result::failure(ready==Ready::Timeout?Code::Timeout:Code::TransportError,"socket accept wait failed");
    }
    output.impl_->socket=peer;
    if(peer>=FD_SETSIZE||!nonblocking(peer)){output.close();return Result::failure(Code::TransportError,"accepted socket setup failed");}
    int enabled=1;(void)setsockopt(peer,IPPROTO_TCP,TCP_NODELAY,&enabled,sizeof(enabled));
#if CONFIG_ESP_TLS_USING_MBEDTLS && CONFIG_MBEDTLS_TLS_SERVER
    if(impl_->secure) {
        if(!copyPem(output.impl_->certificate,{impl_->certificate.data<char>(),impl_->certificate.size()})||
           !copyPem(output.impl_->key,{impl_->key.data<char>(),impl_->key.size()})) {
            output.close();return Result::failure(Code::NoMemory,"accepted TLS identity allocation failed");
        }
        auto& cfg=output.impl_->config;
        cfg.servercert_buf=output.impl_->certificate.data<unsigned char>();cfg.servercert_bytes=static_cast<unsigned>(output.impl_->certificate.size());
        cfg.serverkey_buf=output.impl_->key.data<unsigned char>();cfg.serverkey_bytes=static_cast<unsigned>(output.impl_->key.size());
        cfg.tls_handshake_timeout_ms=impl_->handshakeTimeoutMs;
        output.impl_->tls=esp_tls_init();
        if(!output.impl_->tls){output.close();return Result::failure(Code::NoMemory,"server TLS context allocation failed");}
        if(esp_tls_set_conn_sockfd(output.impl_->tls,peer)!=ESP_OK){output.close();return Result::failure(Code::TlsError,"server TLS socket adoption failed");}
        output.impl_->tlsOwnsSocket=true;
        if(esp_tls_server_session_init(&cfg,peer,output.impl_->tls)!=ESP_OK){output.close();return Result::failure(Code::TlsError,"server TLS setup failed");}
        const auto handshakeDeadline=monotonicMs()+impl_->handshakeTimeoutMs;
        for(;;) {
            const auto result=esp_tls_server_session_continue_async(output.impl_->tls);
            if(result==0)break;
            if(result!=ESP_TLS_ERR_SSL_WANT_READ&&result!=ESP_TLS_ERR_SSL_WANT_WRITE){output.close();return Result::failure(Code::TlsError,"server TLS handshake failed");}
            const auto ready=waitSocket(peer,result==ESP_TLS_ERR_SSL_WANT_WRITE,handshakeDeadline);
            if(ready!=Ready::Yes){output.close();return Result::failure(ready==Ready::Timeout?Code::Timeout:Code::TlsError,"server TLS handshake wait failed");}
        }
        output.impl_->secure=true;
    }
#endif
    output.impl_->connected=true;return {};
}
IoResult AcceptedTransport::read(MutableBytes output,std::uint32_t timeoutMs) noexcept {
    if(!connected())return {IoCode::Closed,0};
    if(output.empty())return {IoCode::Ok,0};
    const auto deadline=monotonicMs()+timeoutMs;
    for(;;) {
        bool wantWrite=false;
        if(impl_->secure) {
            errno=0;const auto count=esp_tls_conn_read(impl_->tls,output.data(),output.size());
            if(count>0)return {IoCode::Ok,static_cast<std::size_t>(count)};
            if(count==0){close();return {IoCode::Closed,0};}
            wantWrite=count==ESP_TLS_ERR_SSL_WANT_WRITE;
            if(count==ESP_TLS_ERR_SSL_TIMEOUT)return {IoCode::Timeout,0};
            if(count!=ESP_TLS_ERR_SSL_WANT_READ&&!wantWrite&&!(count==-1&&retry(errno))){close();return {IoCode::Error,0};}
        } else {
            const auto count=::recv(impl_->socket,output.data(),std::min<std::size_t>(output.size(),INT_MAX),0);
            if(count>0)return {IoCode::Ok,static_cast<std::size_t>(count)};
            if(count==0){close();return {IoCode::Closed,0};}
            if(!retry(errno)){close();return {IoCode::Error,0};}
        }
        const auto ready=waitSocket(impl_->socket,wantWrite,deadline);
        if(ready==Ready::Timeout)return {IoCode::Timeout,0};
        if(ready==Ready::Error){close();return {IoCode::Error,0};}
    }
}
IoResult AcceptedTransport::write(Bytes input,std::uint32_t timeoutMs) noexcept {
    if(!connected())return {IoCode::Closed,0};
    if(input.empty())return {IoCode::Ok,0};
    const auto deadline=monotonicMs()+timeoutMs;
    for(;;) {
        bool wantWrite=true;
        if(impl_->secure) {
            errno=0;const auto count=esp_tls_conn_write(impl_->tls,input.data(),input.size());
            if(count>0)return {IoCode::Ok,static_cast<std::size_t>(count)};
            if(count==0){close();return {IoCode::Closed,0};}
            wantWrite=count!=ESP_TLS_ERR_SSL_WANT_READ;
            if(count==ESP_TLS_ERR_SSL_TIMEOUT){close();return {IoCode::Timeout,0};}
            if(count!=ESP_TLS_ERR_SSL_WANT_READ&&count!=ESP_TLS_ERR_SSL_WANT_WRITE&&!(count==-1&&retry(errno))){close();return {IoCode::Error,0};}
        } else {
            const auto count=::send(impl_->socket,input.data(),std::min<std::size_t>(input.size(),INT_MAX),0);
            if(count>0)return {IoCode::Ok,static_cast<std::size_t>(count)};
            if(count==0){close();return {IoCode::Closed,0};}
            if(!retry(errno)){close();return {IoCode::Error,0};}
        }
        const auto ready=waitSocket(impl_->socket,wantWrite,deadline);
        if(ready==Ready::Timeout){if(impl_->secure)close();return {IoCode::Timeout,0};}
        if(ready==Ready::Error){close();return {IoCode::Error,0};}
    }
}
} // namespace websocket
#endif
