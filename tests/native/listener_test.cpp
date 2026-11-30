#include <websocket/SocketListener.h>
#include <websocket/SocketTransport.h>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <utility>
using namespace websocket;
namespace {
std::size_t checks=0;
#define CHECK(value) do {++checks;if(!(value)){std::fprintf(stderr,"listener failed line %d: %s\n",__LINE__,#value);std::abort();}}while(false)
void send(Transport& transport,std::string_view value) {
    auto rest=bytes(value);
    while(!rest.empty()) { const auto io=transport.write(rest,1000);CHECK(io.code==IoCode::Ok&&io.count>0&&io.count<=rest.size());rest=rest.subspan(io.count); }
}
void receive(Transport& transport,std::string_view expected) {
    std::array<std::uint8_t,64> data{};CHECK(expected.size()<=data.size());std::size_t used=0;
    while(used<expected.size()) {
        const auto io=transport.read({data.data()+used,expected.size()-used},1000);
        CHECK(io.code==IoCode::Ok&&io.count>0&&io.count<=expected.size()-used);used+=io.count;
    }
    CHECK(text({data.data(),used})==expected);
}
void connect(SocketTransport& client,const SocketListener& listener) {
    SocketOptions options;options.host="127.0.0.1";options.port=listener.localPort();options.secure=false;
    CHECK(client.open(options));
}
void options() {
    SocketListener listener;AcceptedTransport peer;
    CHECK(!listener.isOpen()&&listener.localPort()==0&&!peer.connected()&&!peer.isSecure());
    CHECK(listener.accept(peer).code==Code::NotConnected);
    ListenerOptions config;config.secure=false;config.port=0;
    config.bindAddress="localhost";CHECK(listener.open(config).code==Code::InvalidArgument);
    config.bindAddress="127.0.0.1";config.backlog=0;CHECK(listener.open(config).code==Code::InvalidArgument);
    config.backlog=65;CHECK(listener.open(config).code==Code::InvalidArgument);
    config.backlog=4;config.handshakeTimeoutMs=0;CHECK(listener.open(config).code==Code::InvalidArgument);
    config.handshakeTimeoutMs=1000;config.certificatePem="unexpected";CHECK(listener.open(config).code==Code::InvalidArgument);
    config.secure=true;CHECK(listener.open(config).code==Code::InvalidArgument);
    config.privateKeyPem="invalid";
    CHECK(listener.open(config).code==(SocketListener::tlsAvailable()?Code::TlsError:Code::Unsupported));
    config.secure=false;config.certificatePem={};config.privateKeyPem={};
    CHECK(listener.open(config));CHECK(listener.isOpen()&&listener.localPort()>0);
    CHECK(listener.accept(peer,0).code==Code::Timeout&&listener.isOpen()&&!peer.connected());
    std::array<std::uint8_t,4> data{};
    CHECK(peer.read(data,0).code==IoCode::Closed&&peer.write(data,0).code==IoCode::Closed);
    SocketListener moved(std::move(listener));CHECK(moved.isOpen()&&!listener.isOpen());
    moved.close();moved.close();CHECK(!moved.isOpen()&&moved.localPort()==0);
    CHECK(listener.open(config));listener.close(); // A moved-from owner can be reused.
}
void lifecycles() {
    for(int cycle=0;cycle<64;++cycle) {
        SocketListener listener;ListenerOptions config;config.secure=false;config.port=0;CHECK(listener.open(config));
        SocketTransport client1,client2;connect(client1,listener);connect(client2,listener);
        AcceptedTransport first,second;CHECK(listener.accept(first,1000));CHECK(listener.accept(second,1000));
        CHECK(first.connected()&&second.connected()&&!first.isSecure()&&!second.isSecure());
        CHECK(listener.accept(first,0).code==Code::InvalidState&&first.connected());
        std::array<std::uint8_t,4> data{};
        CHECK(first.read(data,0).code==IoCode::Timeout);
        CHECK(first.read({},0).code==IoCode::Ok&&first.write({},0).code==IoCode::Ok);
        listener.close(); // Accepted sockets and Winsock references stay alive.
        send(client1,"one");send(client2,"two");receive(first,"one");receive(second,"two");
        AcceptedTransport moved(std::move(first));CHECK(moved.connected()&&!first.connected());
        send(moved,"reply-one");receive(client1,"reply-one");
        moved.close();moved.close();CHECK(!moved.connected());
        send(second,"reply-two");receive(client2,"reply-two");
        client2.close();CHECK(second.read(data,1000).code==IoCode::Closed&&!second.connected());
        second=std::move(moved);CHECK(!second.connected());
    }
}
}
int main() { options();lifecycles();std::printf("WEBSOCKET_LISTENER_OK checks=%zu lifecycle_cycles=64 simultaneous_peers=2\n",checks); }
