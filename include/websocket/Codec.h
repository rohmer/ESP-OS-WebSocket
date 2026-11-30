#pragma once
#include "Types.h"
namespace websocket {
struct FrameHeader {
    bool fin{true}; Opcode opcode{Opcode::Binary}; bool masked{false};
    std::uint64_t payloadLength{0}; std::array<std::uint8_t,4> mask{};
    std::size_t headerBytes{0};
};
// Codec accepts either direction; Client additionally rejects masked servers.
[[nodiscard]] Result decodeFrameHeader(Bytes input, FrameHeader& output,
                                       std::size_t maxPayloadBytes) noexcept;
[[nodiscard]] Result encodeFrameHeader(const FrameHeader& input, MutableBytes output,
                                       std::size_t& written) noexcept;
void applyMask(MutableBytes data, const std::array<std::uint8_t,4>& key,
               std::uint64_t payloadOffset = 0) noexcept;
[[nodiscard]] bool validCloseCode(std::uint16_t code) noexcept;
class Utf8Validator {
    std::uint32_t codepoint_{0}, minimum_{0}; std::uint8_t remaining_{0}; bool valid_{true};
public:
    [[nodiscard]] bool consume(Bytes data) noexcept;
    [[nodiscard]] bool complete() const noexcept { return valid_ && remaining_ == 0; }
    void reset() noexcept { codepoint_=0; minimum_=0; remaining_=0; valid_=true; }
};
[[nodiscard]] Result createHandshakeKey(Bytes nonce16, std::span<char> output24) noexcept;
[[nodiscard]] Result computeAccept(std::string_view key, std::span<char> output28) noexcept;
// response includes the final CRLFCRLF, and no frame bytes. Rejects unsolicited
// extensions/subprotocols, malformed HTTP and duplicate singleton headers.
[[nodiscard]] Result validateUpgrade(std::string_view response, std::string_view expectedAccept,
                                    std::span<const std::string_view> offeredProtocols,
                                    FixedString<127>& selectedProtocol) noexcept;
} // namespace websocket
