#pragma once
#include "Codec.h"
#include "Transport.h"
#include <Grasp.h>
namespace websocket {
struct Config {
    std::string_view host; // HTTP Host authority, including a nondefault port.
    std::string_view target{"/"};
    std::string_view origin{};
    std::span<const std::string_view> protocols{};
    std::size_t maxFrameBytes{4096};
    std::size_t maxMessageBytes{16384};
    std::size_t maxHeaderBytes{4096};
    std::uint32_t timeoutMs{5000};
    bool allowInsecurePlaintext{false};
    grasp::Placement placement{grasp::Placement::PreferExternal};
};
enum class State : std::uint8_t { Disconnected, Open, Closing, Closed };
enum class EventType : std::uint8_t { None, Text, Binary, Pong, Closed };
// Payload is a view owned by Client, valid until the next poll/connect/disconnect
// or destruction. Copy it before retaining it or sending another task a view.
struct Event { EventType type{EventType::None}; Bytes payload{}; std::uint16_t closeCode{0}; };
class Client {
    friend class Server;
    Transport* transport_{nullptr};
    grasp::Buffer frame_, message_;
    std::size_t frameLimit_{0}, messageLimit_{0}, messageSize_{0};
    std::size_t headerHave_{0}, payloadHave_{0};
    std::array<std::uint8_t,14> header_{};
    std::array<std::uint8_t,125> control_{};
    FrameHeader incoming_{};
    bool headerReady_{false}, fragmented_{false}, closeSent_{false};
    bool serverSide_{false};
    Opcode messageOpcode_{Opcode::Binary};
    Utf8Validator utf8_;
    State state_{State::Disconnected};
    std::uint32_t timeoutMs_{5000};
    FixedString<127> selected_;
    [[nodiscard]] Result writeAll(Bytes data, std::uint64_t deadline) noexcept;
    [[nodiscard]] Result sendFrame(Opcode opcode, Bytes payload, bool fin,
                                   std::uint64_t deadline) noexcept;
    [[nodiscard]] Result fail(Code code, const char* message, std::uint16_t closeCode=1002) noexcept;
public:
    Client() noexcept = default;
    ~Client() noexcept { disconnect(); }
    Client(const Client&) = delete; Client& operator=(const Client&) = delete;
    // The already-connected transport is borrowed, but fatal errors,
    // disconnect() and destruction close it. Config views are needed only here.
    [[nodiscard]] Result connect(Transport& transport, const Config& config) noexcept;
    [[nodiscard]] Result sendText(std::string_view value) noexcept;
    [[nodiscard]] Result sendBinary(Bytes value) noexcept;
    [[nodiscard]] Result ping(Bytes value = {}) noexcept;
    // Starts the close handshake; poll until Closed or explicitly disconnect.
    [[nodiscard]] Result close(std::uint16_t code=1000, std::string_view reason={}) noexcept;
    void disconnect() noexcept;
    // Timeout is nonfatal and retains partial headers, payloads and fragments.
    // Ping is answered automatically. Receive errors close the connection.
    [[nodiscard]] Result poll(Event& output, std::uint32_t timeoutMs=0) noexcept;
    [[nodiscard]] State state() const noexcept { return state_; }
    [[nodiscard]] bool connected() const noexcept { return state_ == State::Open; }
    [[nodiscard]] std::string_view selectedProtocol() const noexcept { return selected_.view(); }
};
} // namespace websocket
