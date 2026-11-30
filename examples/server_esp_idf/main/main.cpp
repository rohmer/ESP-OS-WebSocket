#include <WebSocket.h>
#include <websocket/SocketListener.h>
#include <array>
#include <esp_event.h>
#include <esp_log.h>
#include <esp_netif.h>
#include <nvs.h>
#include <nvs_flash.h>
#include <protocol_examples_common.h>
#include <sdkconfig.h>

namespace {
constexpr const char* tag="websocket_server";
class Identity {
    grasp::Buffer certificate_{0,grasp::Placement::Internal},key_{0,grasp::Placement::Internal};
    static bool read(nvs_handle_t handle,const char* name,grasp::Buffer& output) {
        std::size_t size=0;
        if(nvs_get_blob(handle,name,nullptr,&size)!=ESP_OK||size==0||size>8192||!output.resize(size))return false;
        return nvs_get_blob(handle,name,output.data(),&size)==ESP_OK&&size==output.size();
    }
public:
    ~Identity() { volatile auto* data=key_.data<unsigned char>(); for(std::size_t i=0;i<key_.size();++i)data[i]=0; }
    bool load() {
        nvs_handle_t handle{};
        if(nvs_open("ws_server",NVS_READONLY,&handle)!=ESP_OK)return false;
        const bool loaded=read(handle,"cert",certificate_)&&read(handle,"key",key_);
        nvs_close(handle);return loaded;
    }
    std::string_view certificate() const {return {certificate_.data<char>(),certificate_.size()};}
    std::string_view key() const {return {key_.data<char>(),key_.size()};}
};
bool run(Identity& identity) {
    websocket::SocketListener listener;
    websocket::ListenerOptions options;
    options.bindAddress=CONFIG_WEBSOCKET_SERVER_BIND;options.port=CONFIG_WEBSOCKET_SERVER_PORT;
    options.secure=true;options.certificatePem=identity.certificate();options.privateKeyPem=identity.key();
    auto result=listener.open(options);
    if(!result){ESP_LOGE(tag,"WSS listen failed: %s",result.message);return false;}
    ESP_LOGI(tag,"WSS listening on port %u at /ws",static_cast<unsigned>(listener.localPort()));
    const std::array<std::string_view,1> origins{CONFIG_WEBSOCKET_SERVER_ORIGIN},protocols{"echo"};
    const auto deadline=websocket::monotonicMs()+static_cast<std::uint64_t>(CONFIG_WEBSOCKET_SERVER_RUN_SECONDS)*1000;
    unsigned completed=0;
    while(websocket::monotonicMs()<deadline) {
        websocket::AcceptedTransport transport;
        result=listener.accept(transport,1000);
        if(!result&&(result.code==websocket::Code::Timeout||result.code==websocket::Code::TlsError))continue;
        if(!result){ESP_LOGW(tag,"Connection rejected: %s",result.message);continue;}
        websocket::Server peer;websocket::ServerConfig config;
        config.allowedOrigins=origins;config.protocols=protocols;
        result=peer.accept(transport,config);
        if(!result){ESP_LOGW(tag,"Upgrade rejected: %s",result.message);continue;}
        const auto peerDeadline=websocket::monotonicMs()+15000;
        while(websocket::monotonicMs()<deadline&&websocket::monotonicMs()<peerDeadline) {
            websocket::Event event;result=peer.poll(event,100);
            if(!result&&result.code==websocket::Code::Timeout)continue;
            if(!result)break;
            if(event.type==websocket::EventType::Closed){++completed;break;}
            if(event.type==websocket::EventType::Text)result=peer.sendText(websocket::text(event.payload));
            else if(event.type==websocket::EventType::Binary)result=peer.sendBinary(event.payload);
            if(!result)break;
        }
    }
    listener.close();ESP_LOGI(tag,"WEBSOCKET_SERVER_ESP_EXAMPLE_STOPPED completed=%u",completed);return true;
}
}
extern "C" void app_main() {
    auto status=nvs_flash_init();
    if(status!=ESP_OK){ESP_LOGE(tag,"NVS initialization failed: %s",esp_err_to_name(status));return;}
    // Factory identity is required before touching networking. Never create a
    // demo key, silently erase NVS or fall back to a plaintext listener.
    Identity identity;
    if(!identity.load()){ESP_LOGE(tag,"Provision ws_server cert/key blobs before running this example");return;}
    status=esp_netif_init();if(status==ESP_OK)status=esp_event_loop_create_default();
    if(status!=ESP_OK){ESP_LOGE(tag,"Network initialization failed: %s",esp_err_to_name(status));return;}
    status=example_connect();
    if(status!=ESP_OK){ESP_LOGE(tag,"Network connection failed: %s",esp_err_to_name(status));return;}
    (void)run(identity);
    status=example_disconnect();if(status!=ESP_OK)ESP_LOGW(tag,"Network teardown: %s",esp_err_to_name(status));
}
