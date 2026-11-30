#pragma once
#include "Client.h"
namespace websocket {
// Views are valid only while authorize() runs during accept(). Origin is an
// exact browser-origin string; authorization is a separate application policy.
// The callback must not operate on this Server or its borrowed transport.
struct UpgradeRequest {
    std::string_view target, host, origin, protocols, headers;
};
using Authorize = bool (*)(void* context, const UpgradeRequest& request) noexcept;
struct ServerConfig {
    std::string_view target{"/ws"}; // Exact path + query match; no wildcard routing.
    std::string_view expectedHost{}; // Optional exact HTTP Host check.
    std::span<const std::string_view> allowedOrigins{};
    bool allowAnyOrigin{false};
    bool allowMissingOrigin{false};
    std::span<const std::string_view> protocols{}; // Server preference order.
    bool requireProtocol{false};
    Authorize authorize{nullptr};
    void* authorizeContext{nullptr};
    std::size_t maxFrameBytes{4096}, maxMessageBytes{16384}, maxHeaderBytes{4096};
    std::uint32_t timeoutMs{5000};
    bool allowInsecurePlaintext{false};
    grasp::Placement placement{grasp::Placement::PreferExternal};
};
// One accepted connection, no listener or worker task. Own multiple instances
// to serve multiple peers, each with its own externally serialized transport.
class Server {
    Client connection_;
    bool accepting_{false};
public:
    Server() noexcept = default;
    Server(const Server&)=delete; Server& operator=(const Server&)=delete;
    // Borrows the accepted transport; closes it on rejection, fatal error,
    // disconnect or destruction. Config and authorization views are temporary.
    [[nodiscard]] Result accept(Transport& transport,const ServerConfig& config) noexcept;
    [[nodiscard]] Result sendText(std::string_view value) noexcept { return connection_.sendText(value); }
    [[nodiscard]] Result sendBinary(Bytes value) noexcept { return connection_.sendBinary(value); }
    [[nodiscard]] Result ping(Bytes value={}) noexcept { return connection_.ping(value); }
    [[nodiscard]] Result close(std::uint16_t code=1000,std::string_view reason={}) noexcept { return connection_.close(code,reason); }
    void disconnect() noexcept { connection_.disconnect(); }
    [[nodiscard]] Result poll(Event& event,std::uint32_t timeoutMs=0) noexcept { return connection_.poll(event,timeoutMs); }
    [[nodiscard]] State state() const noexcept { return connection_.state(); }
    [[nodiscard]] bool connected() const noexcept { return connection_.connected(); }
    [[nodiscard]] std::string_view selectedProtocol() const noexcept { return connection_.selectedProtocol(); }
};
} // namespace websocket
