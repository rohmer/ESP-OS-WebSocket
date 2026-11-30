#include "websocket/SocketListener.h"

#if !defined(ESP_PLATFORM)
#include <algorithm>
#include <array>
#include <climits>
#include <cstdio>
#include <cstring>
#include <utility>
#include <limits>
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <time.h>
#endif
#if WEBSOCKET_NATIVE_TLS
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#endif

namespace websocket {
namespace {
bool validPemView(std::string_view value) noexcept {
    if(value.ends_with('\0'))value.remove_suffix(1);
    return !value.empty()&&value.find('\0')==std::string_view::npos;
}

#if defined(_WIN32)
using Socket=SOCKET;
constexpr Socket invalidSocket=INVALID_SOCKET;
int socketError() noexcept {return WSAGetLastError();}
bool retryError(int error) noexcept {return error==WSAEWOULDBLOCK || error==WSAEINPROGRESS || error==WSAEALREADY;}
bool interrupted(int error) noexcept {return error==WSAEINTR;}
void releaseSocket(Socket socket) noexcept {if(socket!=invalidSocket)(void)closesocket(socket);}
bool nonblocking(Socket socket) noexcept {u_long enabled=1;return ioctlsocket(socket,FIONBIO,&enabled)==0;}
#else
using Socket=int;
constexpr Socket invalidSocket=-1;
int socketError() noexcept {return errno;}
bool retryError(int error) noexcept {return error==EAGAIN || error==EWOULDBLOCK || error==EINPROGRESS || error==EALREADY;}
bool interrupted(int error) noexcept {return error==EINTR;}
void releaseSocket(Socket socket) noexcept {if(socket!=invalidSocket)(void)::close(socket);}
bool nonblocking(Socket socket) noexcept {const auto flags=fcntl(socket,F_GETFL,0);return flags>=0 && fcntl(socket,F_SETFL,flags|O_NONBLOCK)==0;}
#endif
std::uint64_t nowMs() noexcept {
#if defined(_WIN32)
    return static_cast<std::uint64_t>(GetTickCount64());
#else
    timespec stamp{};
    if(clock_gettime(CLOCK_MONOTONIC,&stamp)!=0)return 0;
    return static_cast<std::uint64_t>(stamp.tv_sec)*1000+static_cast<std::uint64_t>(stamp.tv_nsec)/1000000;
#endif
}
std::uint32_t remaining(std::uint64_t deadline) noexcept {
    const auto now=nowMs();return now>=deadline?0:static_cast<std::uint32_t>(deadline-now);
}
enum class Ready {Yes,Timeout,Error};
Ready waitSocket(Socket socket,bool write,std::uint64_t deadline) noexcept {
    for(;;) {
#if defined(_WIN32)
        fd_set readSet,writeSet,errorSet;FD_ZERO(&readSet);FD_ZERO(&writeSet);FD_ZERO(&errorSet);
        FD_SET(socket,write?&writeSet:&readSet);FD_SET(socket,&errorSet);
        const auto left=remaining(deadline);timeval timeout{static_cast<long>(left/1000),static_cast<long>((left%1000)*1000)};
        const int result=select(0,&readSet,&writeSet,&errorSet,&timeout);
#else
        pollfd descriptor{socket,static_cast<short>(write?POLLOUT:POLLIN),0};
        const int result=poll(&descriptor,1,static_cast<int>(std::min<std::uint32_t>(remaining(deadline),INT_MAX)));
#endif
        if(result>0)return Ready::Yes;
        if(result==0)return Ready::Timeout;
        if(!interrupted(socketError()))return Ready::Error;
        if(nowMs()>=deadline)return Ready::Timeout;
    }
}
int receive(Socket socket,void* output,int size) noexcept {return static_cast<int>(::recv(socket,static_cast<char*>(output),size,0));}
int transmit(Socket socket,const void* input,int size) noexcept {
#if defined(MSG_NOSIGNAL)
    return static_cast<int>(::send(socket,static_cast<const char*>(input),size,MSG_NOSIGNAL));
#else
    return static_cast<int>(::send(socket,static_cast<const char*>(input),size,0));
#endif
}
#if WEBSOCKET_NATIVE_TLS
int bioCreate(BIO* bio) {BIO_set_init(bio,0);BIO_set_data(bio,nullptr);BIO_set_shutdown(bio,0);return 1;}
int bioDestroy(BIO* bio) {if(!bio)return 0;BIO_set_data(bio,nullptr);BIO_set_init(bio,0);return 1;}
int bioRead(BIO* bio,char* output,int size) {
    BIO_clear_retry_flags(bio);const auto* socket=static_cast<Socket*>(BIO_get_data(bio));
    if(!socket || !output || size<=0)return 0;
    const auto result=receive(*socket,output,size);
    if(result<0 && (retryError(socketError()) || interrupted(socketError())))BIO_set_retry_read(bio);
    return result;
}
int bioWrite(BIO* bio,const char* input,int size) {
    BIO_clear_retry_flags(bio);const auto* socket=static_cast<Socket*>(BIO_get_data(bio));
    if(!socket || !input || size<=0)return 0;
    const auto result=transmit(*socket,input,size);
    if(result<0 && (retryError(socketError()) || interrupted(socketError())))BIO_set_retry_write(bio);
    return result;
}
long bioControl(BIO*,int command,long,void*) {return command==BIO_CTRL_FLUSH?1:0;}
#endif
}

struct AcceptedTransportImpl {
    Socket socket{invalidSocket}; bool connected{false},secure{false};
#if defined(_WIN32)
    bool winsock{false};
#endif
#if WEBSOCKET_NATIVE_TLS
    SSL* ssl{nullptr}; BIO_METHOD* method{nullptr};
#endif
    ~AcceptedTransportImpl() noexcept {release();}
    void release() noexcept {
#if WEBSOCKET_NATIVE_TLS
        if(ssl){SSL_free(ssl);ssl=nullptr;}
        if(method){BIO_meth_free(method);method=nullptr;}
#endif
        releaseSocket(socket);socket=invalidSocket;connected=false;secure=false;
#if defined(_WIN32)
        if(winsock){(void)WSACleanup();winsock=false;}
#endif
    }
};
struct SocketListenerImpl {
    Socket socket{invalidSocket}; std::uint16_t port{0}; bool secure{false};
    std::uint32_t handshakeTimeoutMs{5000};
#if defined(_WIN32)
    bool winsock{false};
#endif
#if WEBSOCKET_NATIVE_TLS
    SSL_CTX* context{nullptr};
#endif
    ~SocketListenerImpl() noexcept {release();}
    void release() noexcept {
#if WEBSOCKET_NATIVE_TLS
        if(context){SSL_CTX_free(context);context=nullptr;}
#endif
        releaseSocket(socket);socket=invalidSocket;port=0;secure=false;
#if defined(_WIN32)
        if(winsock){(void)WSACleanup();winsock=false;}
#endif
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
bool SocketListener::isOpen() const noexcept {return impl_&&impl_->socket!=invalidSocket;}
std::uint16_t SocketListener::localPort() const noexcept {return isOpen()?impl_->port:0;}
bool SocketListener::tlsAvailable() noexcept {
#if WEBSOCKET_NATIVE_TLS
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
#if !WEBSOCKET_NATIVE_TLS
    if(options.secure)return Result::failure(Code::Unsupported,"native TLS server support is not enabled");
#endif
#if defined(_WIN32)
    WSADATA startup{};if(WSAStartup(MAKEWORD(2,2),&startup)!=0)return Result::failure(Code::TransportError,"Winsock initialization failed");
    impl_->winsock=true;
#endif
#if WEBSOCKET_NATIVE_TLS
    if(options.secure) {
        impl_->context=SSL_CTX_new(TLS_server_method());
        if(!impl_->context){close();return Result::failure(Code::TlsError,"TLS server context allocation failed");}
        SSL_CTX_set_verify(impl_->context,SSL_VERIFY_NONE,nullptr); // Browser client certificates are not required.
        if(SSL_CTX_set_min_proto_version(impl_->context,TLS1_2_VERSION)!=1){close();return Result::failure(Code::TlsError,"TLS server version setup failed");}
        BIO* certificateBio=BIO_new_mem_buf(options.certificatePem.data(),static_cast<int>(options.certificatePem.size()));
        X509* certificate=certificateBio?PEM_read_bio_X509_AUX(certificateBio,nullptr,nullptr,nullptr):nullptr;
        const bool certificateOk=certificate&&SSL_CTX_use_certificate(impl_->context,certificate)==1;
        if(certificate)X509_free(certificate);
        bool chainOk=certificateOk;
        if(certificateBio&&certificateOk) {
            while(auto* intermediate=PEM_read_bio_X509(certificateBio,nullptr,nullptr,nullptr)) {
                if(SSL_CTX_add_extra_chain_cert(impl_->context,intermediate)!=1){X509_free(intermediate);chainOk=false;break;}
            }
        }
        if(certificateBio)BIO_free(certificateBio);
        ERR_clear_error();
        BIO* keyBio=BIO_new_mem_buf(options.privateKeyPem.data(),static_cast<int>(options.privateKeyPem.size()));
        auto noPassword=[](char*,int,int,void*)->int{return 0;};
        EVP_PKEY* key=keyBio?PEM_read_bio_PrivateKey(keyBio,nullptr,noPassword,nullptr):nullptr;
        const bool keyOk=key&&SSL_CTX_use_PrivateKey(impl_->context,key)==1;
        if(key)EVP_PKEY_free(key);
        if(keyBio)BIO_free(keyBio);
        if(!chainOk||!keyOk||SSL_CTX_check_private_key(impl_->context)!=1){close();ERR_clear_error();return Result::failure(Code::TlsError,"invalid TLS server certificate or key");}
    }
#endif
    std::array<char,254> address{};std::memcpy(address.data(),options.bindAddress.data(),options.bindAddress.size());
    std::array<char,6> service{};(void)std::snprintf(service.data(),service.size(),"%u",static_cast<unsigned>(options.port));
    addrinfo hints{};hints.ai_family=AF_UNSPEC;hints.ai_socktype=SOCK_STREAM;hints.ai_protocol=IPPROTO_TCP;hints.ai_flags=AI_PASSIVE|AI_NUMERICHOST;
    addrinfo* candidates=nullptr;
    if(getaddrinfo(address.data(),service.data(),&hints,&candidates)!=0){close();return Result::failure(Code::InvalidArgument,"bind address must be numeric");}
    for(auto* candidate=candidates;candidate;candidate=candidate->ai_next) {
        auto socket=::socket(candidate->ai_family,candidate->ai_socktype,candidate->ai_protocol);
        if(socket==invalidSocket)continue;
        int enabled=1;
#if defined(_WIN32)
        (void)setsockopt(socket,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,reinterpret_cast<const char*>(&enabled),sizeof(enabled));
#else
        (void)setsockopt(socket,SOL_SOCKET,SO_REUSEADDR,&enabled,sizeof(enabled));
#endif
        if(nonblocking(socket)&&::bind(socket,candidate->ai_addr,static_cast<int>(candidate->ai_addrlen))==0&&::listen(socket,options.backlog)==0){impl_->socket=socket;break;}
        releaseSocket(socket);
    }
    freeaddrinfo(candidates);
    if(impl_->socket==invalidSocket){close();return Result::failure(Code::TransportError,"cannot bind or listen");}
    sockaddr_storage bound{};
#if defined(_WIN32)
    int length=sizeof(bound);
#else
    socklen_t length=sizeof(bound);
#endif
    if(getsockname(impl_->socket,reinterpret_cast<sockaddr*>(&bound),&length)!=0){close();return Result::failure(Code::TransportError,"cannot inspect listener port");}
    impl_->port=ntohs(bound.ss_family==AF_INET?reinterpret_cast<const sockaddr_in*>(&bound)->sin_port:reinterpret_cast<const sockaddr_in6*>(&bound)->sin6_port);
    impl_->secure=options.secure;impl_->handshakeTimeoutMs=options.handshakeTimeoutMs;return {};
}
Result SocketListener::accept(AcceptedTransport& output,std::uint32_t timeoutMs) noexcept {
    if(!isOpen())return Result::failure(Code::NotConnected,"listener is closed");
    if(output.connected())return Result::failure(Code::InvalidState,"accepted transport already connected");
    if(!output.impl_)output.impl_=grasp::makeUnique<AcceptedTransportImpl>(grasp::Placement::Internal);
    if(!output.impl_)return Result::failure(Code::NoMemory,"accepted transport allocation failed");
    output.close();
    const auto deadline=nowMs()+timeoutMs;
    Socket peer=invalidSocket;
    for(;;) {
        peer=::accept(impl_->socket,nullptr,nullptr);
        if(peer!=invalidSocket)break;
        if(!retryError(socketError())&&!interrupted(socketError()))return Result::failure(Code::TransportError,"socket accept failed");
        const auto ready=waitSocket(impl_->socket,false,deadline);
        if(ready!=Ready::Yes)return Result::failure(ready==Ready::Timeout?Code::Timeout:Code::TransportError,"socket accept wait failed");
    }
    output.impl_->socket=peer;
    if(!nonblocking(peer)){output.close();return Result::failure(Code::TransportError,"accepted socket setup failed");}
#if defined(_WIN32)
    WSADATA startup{};
    if(WSAStartup(MAKEWORD(2,2),&startup)!=0){output.close();return Result::failure(Code::TransportError,"accepted Winsock reference failed");}
    output.impl_->winsock=true;
#endif
    int enabled=1;(void)setsockopt(peer,IPPROTO_TCP,TCP_NODELAY,reinterpret_cast<const char*>(&enabled),sizeof(enabled));
#if defined(SO_NOSIGPIPE)
    (void)setsockopt(peer,SOL_SOCKET,SO_NOSIGPIPE,&enabled,sizeof(enabled));
#endif
#if WEBSOCKET_NATIVE_TLS
    if(impl_->secure) {
        output.impl_->ssl=SSL_new(impl_->context);
        output.impl_->method=BIO_meth_new(BIO_TYPE_SOURCE_SINK,"WebSocket accepted socket");
        if(!output.impl_->ssl||!output.impl_->method||BIO_meth_set_create(output.impl_->method,bioCreate)!=1||BIO_meth_set_destroy(output.impl_->method,bioDestroy)!=1||BIO_meth_set_read(output.impl_->method,bioRead)!=1||BIO_meth_set_write(output.impl_->method,bioWrite)!=1||BIO_meth_set_ctrl(output.impl_->method,bioControl)!=1){output.close();return Result::failure(Code::TlsError,"accepted TLS setup failed");}
        BIO* bio=BIO_new(output.impl_->method);
        if(!bio){output.close();return Result::failure(Code::TlsError,"accepted TLS I/O allocation failed");}
        BIO_set_data(bio,&output.impl_->socket);BIO_set_init(bio,1);SSL_set_bio(output.impl_->ssl,bio,bio);
        (void)SSL_set_mode(output.impl_->ssl,SSL_MODE_ENABLE_PARTIAL_WRITE|SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        const auto handshakeDeadline=nowMs()+impl_->handshakeTimeoutMs;
        for(;;) {
            ERR_clear_error();const int status=SSL_accept(output.impl_->ssl);
            if(status==1)break;
            const auto error=SSL_get_error(output.impl_->ssl,status);
            if(error!=SSL_ERROR_WANT_READ&&error!=SSL_ERROR_WANT_WRITE){output.close();return Result::failure(Code::TlsError,"TLS server handshake failed");}
            const auto ready=waitSocket(peer,error==SSL_ERROR_WANT_WRITE,handshakeDeadline);
            if(ready!=Ready::Yes){output.close();return Result::failure(ready==Ready::Timeout?Code::Timeout:Code::TlsError,"TLS server handshake wait failed");}
        }
        output.impl_->secure=true;
    }
#endif
    output.impl_->connected=true;return {};
}
IoResult AcceptedTransport::read(MutableBytes output,std::uint32_t timeoutMs) noexcept {
    if(!connected())return {IoCode::Closed,0};
    if(output.empty())return {IoCode::Ok,0};
    const auto deadline=nowMs()+timeoutMs;
    for(;;) {
        bool wantWrite=false;
#if WEBSOCKET_NATIVE_TLS
        if(impl_->secure) {
            std::size_t count=0;ERR_clear_error();const auto status=SSL_read_ex(impl_->ssl,output.data(),output.size(),&count);
            if(status==1)return {IoCode::Ok,count};
            const auto error=SSL_get_error(impl_->ssl,status);
            if(error==SSL_ERROR_ZERO_RETURN){close();return {IoCode::Closed,0};}
            if(error!=SSL_ERROR_WANT_READ && error!=SSL_ERROR_WANT_WRITE){close();return {IoCode::Error,0};}
            wantWrite=error==SSL_ERROR_WANT_WRITE;
        } else
#endif
        {
            const int count=receive(impl_->socket,output.data(),static_cast<int>(std::min<std::size_t>(output.size(),INT_MAX)));
            if(count>0)return {IoCode::Ok,static_cast<std::size_t>(count)};
            if(count==0){close();return {IoCode::Closed,0};}
            if(!retryError(socketError()) && !interrupted(socketError())){close();return {IoCode::Error,0};}
        }
        const auto ready=waitSocket(impl_->socket,wantWrite,deadline);
        if(ready==Ready::Timeout)return {IoCode::Timeout,0};
        if(ready==Ready::Error){close();return {IoCode::Error,0};}
    }
}
IoResult AcceptedTransport::write(Bytes input,std::uint32_t timeoutMs) noexcept {
    if(!connected())return {IoCode::Closed,0};
    if(input.empty())return {IoCode::Ok,0};
    const auto deadline=nowMs()+timeoutMs;
    for(;;) {
        bool wantWrite=true;
#if WEBSOCKET_NATIVE_TLS
        if(impl_->secure) {
            std::size_t count=0;ERR_clear_error();const auto status=SSL_write_ex(impl_->ssl,input.data(),input.size(),&count);
            if(status==1)return {IoCode::Ok,count};
            const auto error=SSL_get_error(impl_->ssl,status);
            if(error!=SSL_ERROR_WANT_READ && error!=SSL_ERROR_WANT_WRITE){close();return {IoCode::Error,0};}
            wantWrite=error==SSL_ERROR_WANT_WRITE;
        } else
#endif
        {
            const int count=transmit(impl_->socket,input.data(),static_cast<int>(std::min<std::size_t>(input.size(),INT_MAX)));
            if(count>0)return {IoCode::Ok,static_cast<std::size_t>(count)};
            if(count==0){close();return {IoCode::Closed,0};}
            if(!retryError(socketError()) && !interrupted(socketError())){close();return {IoCode::Error,0};}
        }
        const auto ready=waitSocket(impl_->socket,wantWrite,deadline);
        if(ready==Ready::Timeout){if(impl_->secure)close();return {IoCode::Timeout,0};}
        if(ready==Ready::Error){close();return {IoCode::Error,0};}
    }
}

}
#endif
