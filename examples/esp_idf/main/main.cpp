#include <WebSocket.h>
#include <websocket/SocketTransport.h>
#include <array>
#include <cstdio>
#include <ctime>
#include <esp_event.h>
#include <esp_log.h>
#include <esp_netif.h>
#include <esp_netif_sntp.h>
#include <nvs_flash.h>
#include <protocol_examples_common.h>
#include <sdkconfig.h>

namespace {
constexpr const char* tag="websocket_example";
#if CONFIG_WEBSOCKET_EXAMPLE_CUSTOM_CA
extern const std::uint8_t caStart[] asm("_binary_trusted_ca_pem_start");
extern const std::uint8_t caEnd[] asm("_binary_trusted_ca_pem_end");
#endif
bool check(websocket::Result result,const char* operation) {
    if(result)return true;
    ESP_LOGE(tag,"%s failed: %s (code=%u)",operation,result.message,static_cast<unsigned>(result.code));
    return false;
}
bool prepareClock() {
    constexpr std::time_t january2024=1704067200;
    if(std::time(nullptr)>=january2024)return true;
    esp_sntp_config_t config=ESP_NETIF_SNTP_DEFAULT_CONFIG(CONFIG_WEBSOCKET_EXAMPLE_SNTP_SERVER);
    auto result=esp_netif_sntp_init(&config);
    if(result!=ESP_OK) {ESP_LOGE(tag,"SNTP initialization failed: %s",esp_err_to_name(result));return false;}
    result=esp_netif_sntp_sync_wait(pdMS_TO_TICKS(15000));esp_netif_sntp_deinit();
    if(result!=ESP_OK || std::time(nullptr)<january2024) {ESP_LOGE(tag,"No usable certificate-validation clock");return false;}
    return true;
}
bool runDemo() {
    // Network/Wi-Fi is active before this call, providing the SDK RNG entropy
    // prerequisites. The transport outlives its borrowed Client.
    websocket::SocketTransport transport;websocket::Client client;
    websocket::SocketOptions endpoint;endpoint.host=CONFIG_WEBSOCKET_EXAMPLE_HOST;
    endpoint.port=CONFIG_WEBSOCKET_EXAMPLE_PORT;endpoint.secure=true;
#if CONFIG_WEBSOCKET_EXAMPLE_CUSTOM_CA
    endpoint.caPem={reinterpret_cast<const char*>(caStart),static_cast<std::size_t>(caEnd-caStart)};
#else
    endpoint.useCertificateBundle=true;
#endif
    if(!check(transport.open(endpoint),"verified TLS connect"))return false;
    std::array<char,264> authority{};
    const auto host=std::string_view(CONFIG_WEBSOCKET_EXAMPLE_HOST);
    const bool ipv6=host.find(':')!=std::string_view::npos;
    (void)std::snprintf(authority.data(),authority.size(),ipv6?"[%s]:%u":"%s:%u",CONFIG_WEBSOCKET_EXAMPLE_HOST,static_cast<unsigned>(CONFIG_WEBSOCKET_EXAMPLE_PORT));
    websocket::Config config;config.host=authority.data();config.target=CONFIG_WEBSOCKET_EXAMPLE_TARGET;
    // allowInsecurePlaintext remains false. No fallback or trust bypass exists.
    if(!check(client.connect(transport,config),"WebSocket upgrade"))return false;
    constexpr std::string_view message="hello from ESP-OS";
    if(!check(client.sendText(message),"send text"))return false;
    bool echoed=false;const auto deadline=websocket::monotonicMs()+10000;
    while(websocket::monotonicMs()<deadline) {
        websocket::Event event;const auto result=client.poll(event,250);
        if(!result && result.code==websocket::Code::Timeout)continue;
        if(!check(result,"poll"))return false;
        if(event.type==websocket::EventType::Text && websocket::text(event.payload)==message){echoed=true;break;}
        if(event.type==websocket::EventType::Closed)break;
    }
    if(!echoed){ESP_LOGE(tag,"Expected text echo was not received");return false;}
    if(!check(client.close(),"close handshake"))return false;
    const auto closeDeadline=websocket::monotonicMs()+5000;
    while(websocket::monotonicMs()<closeDeadline) {
        websocket::Event event;const auto result=client.poll(event,250);
        if(!result && result.code==websocket::Code::Timeout)continue;
        if(!check(result,"close poll"))return false;
        if(event.type==websocket::EventType::Closed){ESP_LOGI(tag,"WEBSOCKET_ESP_EXAMPLE_OK");return true;}
    }
    ESP_LOGE(tag,"Peer did not complete the close handshake");return false;
}
}

extern "C" void app_main() {
    if(std::string_view(CONFIG_WEBSOCKET_EXAMPLE_HOST)=="server.example.invalid") {
        ESP_LOGE(tag,"Configure a WebSocket TLS echo endpoint in menuconfig before running");return;
    }
    // Storage errors require explicit resolution; do not erase application NVS.
    auto result=nvs_flash_init();
    if(result!=ESP_OK){ESP_LOGE(tag,"NVS initialization failed: %s",esp_err_to_name(result));return;}
    result=esp_netif_init();if(result==ESP_OK)result=esp_event_loop_create_default();
    if(result!=ESP_OK){ESP_LOGE(tag,"Network initialization failed: %s",esp_err_to_name(result));return;}
    result=example_connect();
    if(result!=ESP_OK){ESP_LOGE(tag,"Network connection failed: %s",esp_err_to_name(result));return;}
    if(prepareClock())(void)runDemo();
    result=example_disconnect();
    if(result!=ESP_OK)ESP_LOGW(tag,"Network teardown returned: %s",esp_err_to_name(result));
}
