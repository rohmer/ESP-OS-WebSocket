#include "websocket/SocketTransport.h"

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
#include <bcrypt.h>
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
struct SocketTransportImpl {
    Socket socket{invalidSocket};
    bool connected{false},secure{false};
#if defined(_WIN32)
    bool winsock{false};
#endif
#if WEBSOCKET_NATIVE_TLS
    SSL_CTX* context{nullptr};SSL* ssl{nullptr};BIO_METHOD* method{nullptr};
#endif
    ~SocketTransportImpl() noexcept {release();}
    void release() noexcept {
#if WEBSOCKET_NATIVE_TLS
        if(ssl){SSL_free(ssl);ssl=nullptr;}
        if(context){SSL_CTX_free(context);context=nullptr;}
        if(method){BIO_meth_free(method);method=nullptr;}
#endif
        releaseSocket(socket);socket=invalidSocket;connected=false;secure=false;
#if defined(_WIN32)
        if(winsock){(void)WSACleanup();winsock=false;}
#endif
    }
};
SocketTransport::SocketTransport() noexcept:impl_(grasp::makeUnique<SocketTransportImpl>(grasp::Placement::Internal)){}
SocketTransport::~SocketTransport() noexcept=default;
SocketTransport::SocketTransport(SocketTransport&&) noexcept=default;
SocketTransport& SocketTransport::operator=(SocketTransport&&) noexcept=default;
void SocketTransport::close() noexcept {if(impl_)impl_->release();}
bool SocketTransport::connected() const noexcept{return impl_ && impl_->connected;}
bool SocketTransport::isSecure() const noexcept{return connected() && impl_->secure;}
bool SocketTransport::tlsAvailable() noexcept {
#if WEBSOCKET_NATIVE_TLS
    return true;
#else
    return false;
#endif
}
Result SocketTransport::open(const SocketOptions& options) noexcept {
    close();
    if(!impl_)return Result::failure(Code::NoMemory,"socket transport allocation failed");
    if(options.host.empty() || options.host.size()>253 || options.host.find('\0')!=std::string_view::npos || !options.port || options.caPem.size()>65536 || (!options.secure && (!options.caPem.empty() || options.useCertificateBundle)))
        return Result::failure(Code::InvalidArgument,"invalid socket endpoint or CA PEM");
    if(options.useCertificateBundle)return Result::failure(Code::Unsupported,"SDK certificate bundle is not available natively");
#if !WEBSOCKET_NATIVE_TLS
    if(options.secure)return Result::failure(Code::Unsupported,"native TLS support is not enabled");
#endif
    std::array<char,254> host{};std::memcpy(host.data(),options.host.data(),options.host.size());
    std::array<char,6> service{};(void)std::snprintf(service.data(),service.size(),"%u",static_cast<unsigned>(options.port));
#if defined(_WIN32)
    WSADATA startup{};if(WSAStartup(MAKEWORD(2,2),&startup)!=0)return Result::failure(Code::TransportError,"Winsock initialization failed");
    impl_->winsock=true;
#endif
    const auto deadline=nowMs()+options.connectTimeoutMs;
    addrinfo hints{};hints.ai_socktype=SOCK_STREAM;hints.ai_protocol=IPPROTO_TCP;hints.ai_family=AF_UNSPEC;
    addrinfo* addresses=nullptr;
    if(getaddrinfo(host.data(),service.data(),&hints,&addresses)!=0){close();return Result::failure(Code::TransportError,"hostname resolution failed");}
    bool timedOut=false;
    for(auto* address=addresses;address;address=address->ai_next) {
        auto socket=::socket(address->ai_family,address->ai_socktype,address->ai_protocol);
        if(socket==invalidSocket)continue;
        if(!nonblocking(socket)){releaseSocket(socket);continue;}
        int enabled=1;(void)setsockopt(socket,IPPROTO_TCP,TCP_NODELAY,reinterpret_cast<const char*>(&enabled),sizeof(enabled));
#if defined(SO_NOSIGPIPE)
        (void)setsockopt(socket,SOL_SOCKET,SO_NOSIGPIPE,&enabled,sizeof(enabled));
#endif
        const auto result=::connect(socket,address->ai_addr,static_cast<int>(address->ai_addrlen));
        bool established=result==0;
        if(!established && retryError(socketError())) {
            const auto ready=waitSocket(socket,true,deadline);
            if(ready==Ready::Timeout)timedOut=true;
            if(ready==Ready::Yes) {
                int error=0;
#if defined(_WIN32)
                int length=sizeof(error);
#else
                socklen_t length=sizeof(error);
#endif
                established=getsockopt(socket,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&error),&length)==0 && error==0;
            }
        }
        if(established){impl_->socket=socket;break;}
        releaseSocket(socket);if(nowMs()>=deadline){timedOut=true;break;}
    }
    freeaddrinfo(addresses);
    if(impl_->socket==invalidSocket){close();return Result::failure(timedOut?Code::Timeout:Code::TransportError,"TCP connection failed");}
#if WEBSOCKET_NATIVE_TLS
    if(options.secure) {
        impl_->context=SSL_CTX_new(TLS_client_method());
        if(!impl_->context){close();return Result::failure(Code::TlsError,"TLS context allocation failed");}
        SSL_CTX_set_verify(impl_->context,SSL_VERIFY_PEER,nullptr);
        if(SSL_CTX_set_min_proto_version(impl_->context,TLS1_2_VERSION)!=1){close();return Result::failure(Code::TlsError,"TLS minimum version setup failed");}
        int trust=0;
        if(options.caPem.empty())trust=SSL_CTX_set_default_verify_paths(impl_->context);
        else {
            BIO* pem=BIO_new_mem_buf(options.caPem.data(),static_cast<int>(options.caPem.size()));
            if(pem) {
                unsigned count=0;
                while(auto* certificate=PEM_read_bio_X509(pem,nullptr,nullptr,nullptr)) {
                    if(X509_STORE_add_cert(SSL_CTX_get_cert_store(impl_->context),certificate)==1)++count;
                    X509_free(certificate);
                }
                BIO_free(pem);ERR_clear_error();trust=count>0?1:0;
            }
        }
        if(trust!=1){close();return Result::failure(Code::TlsError,"TLS trust configuration failed");}
        impl_->ssl=SSL_new(impl_->context);impl_->method=BIO_meth_new(BIO_TYPE_SOURCE_SINK,"WebSocket nonblocking socket");
        if(!impl_->ssl || !impl_->method || BIO_meth_set_create(impl_->method,bioCreate)!=1 || BIO_meth_set_destroy(impl_->method,bioDestroy)!=1 || BIO_meth_set_read(impl_->method,bioRead)!=1 || BIO_meth_set_write(impl_->method,bioWrite)!=1 || BIO_meth_set_ctrl(impl_->method,bioControl)!=1) {
            close();return Result::failure(Code::TlsError,"TLS I/O setup failed");
        }
        BIO* bio=BIO_new(impl_->method);
        if(!bio){close();return Result::failure(Code::TlsError,"TLS I/O allocation failed");}
        BIO_set_data(bio,&impl_->socket);BIO_set_init(bio,1);SSL_set_bio(impl_->ssl,bio,bio);
        (void)SSL_set_mode(impl_->ssl,SSL_MODE_ENABLE_PARTIAL_WRITE|SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        std::array<unsigned char,16> address{};
        const bool numeric=inet_pton(AF_INET,host.data(),address.data())==1 || inet_pton(AF_INET6,host.data(),address.data())==1;
        const int identity=numeric?X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(impl_->ssl),host.data()):SSL_set1_host(impl_->ssl,host.data());
        if(identity!=1 || (!numeric && SSL_set_tlsext_host_name(impl_->ssl,host.data())!=1)){close();return Result::failure(Code::TlsError,"TLS peer identity setup failed");}
        for(;;) {
            ERR_clear_error();const int status=SSL_connect(impl_->ssl);
            if(status==1)break;
            const auto error=SSL_get_error(impl_->ssl,status);
            if(error!=SSL_ERROR_WANT_READ && error!=SSL_ERROR_WANT_WRITE){close();return Result::failure(Code::TlsError,"TLS handshake or peer verification failed");}
            const auto ready=waitSocket(impl_->socket,error==SSL_ERROR_WANT_WRITE,deadline);
            if(ready!=Ready::Yes){close();return Result::failure(ready==Ready::Timeout?Code::Timeout:Code::TlsError,"TLS handshake wait failed");}
        }
        if(SSL_get_verify_result(impl_->ssl)!=X509_V_OK){close();return Result::failure(Code::TlsError,"TLS certificate verification failed");}
        impl_->secure=true;
    }
#endif
    impl_->connected=true;return Result::success();
}
IoResult SocketTransport::read(MutableBytes output,std::uint32_t timeoutMs) noexcept {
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
IoResult SocketTransport::write(Bytes input,std::uint32_t timeoutMs) noexcept {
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
std::uint64_t monotonicMs() noexcept { return nowMs(); }
Result randomBytes(MutableBytes output) noexcept {
    if(output.empty())return Result::success();
#if defined(_WIN32)
    std::size_t offset=0;
    while(offset<output.size()) {
        const auto count=static_cast<ULONG>(std::min<std::size_t>(output.size()-offset,std::numeric_limits<ULONG>::max()));
        if(BCryptGenRandom(nullptr,output.data()+offset,count,BCRYPT_USE_SYSTEM_PREFERRED_RNG)!=0)
            return Result::failure(Code::EntropyError,"OS random generator failed");
        offset+=count;
    }
#else
    const int descriptor=::open("/dev/urandom",O_RDONLY
#if defined(O_CLOEXEC)
        |O_CLOEXEC
#endif
    );
    if(descriptor<0)return Result::failure(Code::EntropyError,"OS random source unavailable");
    std::size_t offset=0;
    while(offset<output.size()) {
        const auto count=::read(descriptor,output.data()+offset,std::min<std::size_t>(output.size()-offset,static_cast<std::size_t>(SSIZE_MAX)));
        if(count>0){offset+=static_cast<std::size_t>(count);continue;}
        if(count<0 && errno==EINTR)continue;
        (void)::close(descriptor);return Result::failure(Code::EntropyError,"OS random source failed");
    }
    (void)::close(descriptor);
#endif
    return Result::success();
}

}
#endif
