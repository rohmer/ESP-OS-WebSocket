#include "websocket/Codec.h"
#include <algorithm>
#include <bit>
#include <limits>

namespace websocket {
namespace {
constexpr Result protocol(const char* message) noexcept {
    return Result::failure(Code::ProtocolError, message);
}
constexpr bool knownOpcode(Opcode opcode) noexcept {
    return opcode == Opcode::Continuation || opcode == Opcode::Text || opcode == Opcode::Binary ||
           opcode == Opcode::Close || opcode == Opcode::Ping || opcode == Opcode::Pong;
}
constexpr bool control(Opcode opcode) noexcept {
    return (static_cast<std::uint8_t>(opcode) & 8U) != 0;
}
constexpr char lower(char value) noexcept {
    return value >= 'A' && value <= 'Z' ? static_cast<char>(value + ('a' - 'A')) : value;
}
bool equalInsensitive(std::string_view left, std::string_view right) noexcept {
    if (left.size() != right.size()) return false;
    for (std::size_t i = 0; i < left.size(); ++i) if (lower(left[i]) != lower(right[i])) return false;
    return true;
}
bool tokenChar(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           std::string_view("!#$%&'*+-.^_`|~").find(c) != std::string_view::npos;
}
bool token(std::string_view value) noexcept {
    if (value.empty()) return false;
    for (char c : value) if (!tokenChar(c)) return false;
    return true;
}
std::string_view trim(std::string_view value) noexcept {
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1);
    return value;
}
bool fieldValue(std::string_view value) noexcept {
    for (unsigned char c : value) if ((c < 0x20U && c != '\t') || c == 0x7fU) return false;
    return true;
}
// Returns false for invalid list grammar, regardless of whether a desired token
// appeared earlier. An empty element is rejected to avoid ambiguous upgrades.
bool connectionTokens(std::string_view value, bool& upgrade) noexcept {
    while (true) {
        const auto comma = value.find(',');
        const auto item = trim(value.substr(0, comma));
        if (!token(item)) return false;
        if (equalInsensitive(item, "upgrade")) upgrade = true;
        if (comma == std::string_view::npos) return true;
        value.remove_prefix(comma + 1);
    }
}
constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
void base64(Bytes input, std::span<char> output) noexcept {
    std::size_t out = 0;
    for (std::size_t i = 0; i < input.size(); i += 3) {
        const std::uint32_t a = input[i];
        const std::uint32_t b = i + 1 < input.size() ? input[i + 1] : 0U;
        const std::uint32_t c = i + 2 < input.size() ? input[i + 2] : 0U;
        const auto word = (a << 16U) | (b << 8U) | c;
        output[out++] = alphabet[(word >> 18U) & 63U];
        output[out++] = alphabet[(word >> 12U) & 63U];
        output[out++] = i + 1 < input.size() ? alphabet[(word >> 6U) & 63U] : '=';
        output[out++] = i + 2 < input.size() ? alphabet[word & 63U] : '=';
    }
}
// SHA-1 is used only for RFC 6455's public handshake proof. The single bounded
// input is 24 key bytes + 36 GUID bytes; this is not a password/key hash API.
std::array<std::uint8_t, 20> handshakeSha1(std::string_view key) noexcept {
    constexpr std::string_view guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    std::array<std::uint8_t, 128> padded{};
    std::copy(key.begin(), key.end(), padded.begin());
    std::copy(guid.begin(), guid.end(), padded.begin() + 24);
    padded[60] = 0x80;
    padded[126] = 1; // 60 * 8 == 0x01e0 bits, big endian.
    padded[127] = 0xe0;
    std::array<std::uint32_t, 5> hash{0x67452301U, 0xefcdab89U, 0x98badcfeU, 0x10325476U, 0xc3d2e1f0U};
    for (std::size_t block = 0; block < padded.size(); block += 64) {
        std::array<std::uint32_t, 80> words{};
        for (std::size_t i = 0; i < 16; ++i) {
            const auto p = block + i * 4;
            words[i] = (static_cast<std::uint32_t>(padded[p]) << 24U) |
                       (static_cast<std::uint32_t>(padded[p + 1]) << 16U) |
                       (static_cast<std::uint32_t>(padded[p + 2]) << 8U) | padded[p + 3];
        }
        for (std::size_t i = 16; i < words.size(); ++i)
            words[i] = std::rotl(words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16], 1);
        auto a = hash[0], b = hash[1], c = hash[2], d = hash[3], e = hash[4];
        for (std::size_t i = 0; i < words.size(); ++i) {
            std::uint32_t f = 0, constant = 0;
            if (i < 20) { f = (b & c) | (~b & d); constant = 0x5a827999U; }
            else if (i < 40) { f = b ^ c ^ d; constant = 0x6ed9eba1U; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); constant = 0x8f1bbcdcU; }
            else { f = b ^ c ^ d; constant = 0xca62c1d6U; }
            const auto next = std::rotl(a, 5) + f + e + constant + words[i];
            e = d; d = c; c = std::rotl(b, 30); b = a; a = next;
        }
        hash[0] += a; hash[1] += b; hash[2] += c; hash[3] += d; hash[4] += e;
    }
    std::array<std::uint8_t, 20> result{};
    for (std::size_t i = 0; i < hash.size(); ++i)
        for (std::size_t j = 0; j < 4; ++j) result[i * 4 + j] = static_cast<std::uint8_t>(hash[i] >> (24U - j * 8U));
    return result;
}
} // namespace

Result decodeFrameHeader(Bytes input, FrameHeader& output, std::size_t maxPayloadBytes) noexcept {
    if (input.size() < 2) return Result::failure(Code::NeedMore, "incomplete frame header");
    FrameHeader decoded;
    decoded.fin = (input[0] & 0x80U) != 0;
    decoded.opcode = static_cast<Opcode>(input[0] & 0x0fU);
    decoded.masked = (input[1] & 0x80U) != 0;
    if ((input[0] & 0x70U) != 0 || !knownOpcode(decoded.opcode)) return protocol("reserved frame flags or opcode");
    const auto sizeTag = input[1] & 0x7fU;
    if (control(decoded.opcode) && (!decoded.fin || sizeTag > 125U)) return protocol("invalid control frame");
    const std::size_t extended = sizeTag == 126U ? 2 : sizeTag == 127U ? 8 : 0;
    const std::size_t lengthBytes = 2 + extended;
    if (input.size() < lengthBytes) return Result::failure(Code::NeedMore, "incomplete frame length");
    decoded.payloadLength = sizeTag;
    if (extended != 0) {
        decoded.payloadLength = 0;
        if (extended == 8 && (input[2] & 0x80U) != 0) return protocol("frame length exceeds 63 bits");
        for (std::size_t i = 2; i < lengthBytes; ++i) decoded.payloadLength = (decoded.payloadLength << 8U) | input[i];
        if ((extended == 2 && decoded.payloadLength < 126U) || (extended == 8 && decoded.payloadLength < 65536U))
            return protocol("nonminimal frame length");
    }
    if (decoded.payloadLength > maxPayloadBytes) return Result::failure(Code::MessageTooLarge, "frame exceeds configured limit");
    decoded.headerBytes = lengthBytes + (decoded.masked ? 4 : 0);
    if (input.size() < decoded.headerBytes) return Result::failure(Code::NeedMore, "incomplete masking key");
    if (decoded.masked) std::copy_n(input.data() + lengthBytes, 4, decoded.mask.begin());
    output = decoded;
    return Result::success();
}

Result encodeFrameHeader(const FrameHeader& input, MutableBytes output, std::size_t& written) noexcept {
    written = 0;
    if (!knownOpcode(input.opcode) || input.payloadLength > 0x7fffffffffffffffULL ||
        (control(input.opcode) && (!input.fin || input.payloadLength > 125U)))
        return Result::failure(Code::InvalidArgument, "invalid frame header");
    const std::size_t extended = input.payloadLength <= 125U ? 0 : input.payloadLength <= 65535U ? 2 : 8;
    const std::size_t needed = 2 + extended + (input.masked ? 4 : 0);
    if (output.size() < needed) return Result::failure(Code::MessageTooLarge, "frame header output is too small");
    output[0] = static_cast<std::uint8_t>((input.fin ? 0x80U : 0U) | static_cast<std::uint8_t>(input.opcode));
    output[1] = static_cast<std::uint8_t>((input.masked ? 0x80U : 0U) |
        (extended == 0 ? input.payloadLength : extended == 2 ? 126U : 127U));
    for (std::size_t i = 0; i < extended; ++i)
        output[2 + i] = static_cast<std::uint8_t>(input.payloadLength >> ((extended - i - 1) * 8));
    if (input.masked) std::copy(input.mask.begin(), input.mask.end(), output.begin() + 2 + extended);
    written = needed;
    return Result::success();
}

void applyMask(MutableBytes data, const std::array<std::uint8_t, 4>& key, std::uint64_t payloadOffset) noexcept {
    for (std::size_t i = 0; i < data.size(); ++i) data[i] ^= key[(static_cast<std::size_t>(payloadOffset & 3U) + i % 4) % 4];
}

bool validCloseCode(std::uint16_t code) noexcept {
    if (code >= 3000 && code <= 4999) return true;
    return code == 1000 || code == 1001 || code == 1002 || code == 1003 ||
           (code >= 1007 && code <= 1014);
}

bool Utf8Validator::consume(Bytes data) noexcept {
    if (!valid_) return false;
    for (auto byte : data) {
        if (remaining_ != 0) {
            if ((byte & 0xc0U) != 0x80U) { valid_ = false; return false; }
            codepoint_ = (codepoint_ << 6U) | (byte & 0x3fU);
            if (--remaining_ == 0 && (codepoint_ < minimum_ || codepoint_ > 0x10ffffU ||
                                    (codepoint_ >= 0xd800U && codepoint_ <= 0xdfffU))) {
                valid_ = false; return false;
            }
        } else if (byte < 0x80U) {
            continue;
        } else if (byte >= 0xc2U && byte <= 0xdfU) {
            codepoint_ = byte & 0x1fU; remaining_ = 1; minimum_ = 0x80U;
        } else if (byte >= 0xe0U && byte <= 0xefU) {
            codepoint_ = byte & 0x0fU; remaining_ = 2; minimum_ = 0x800U;
        } else if (byte >= 0xf0U && byte <= 0xf4U) {
            codepoint_ = byte & 7U; remaining_ = 3; minimum_ = 0x10000U;
        } else { valid_ = false; return false; }
    }
    return true;
}

Result createHandshakeKey(Bytes nonce16, std::span<char> output24) noexcept {
    if (nonce16.size() != 16 || output24.size() < 24)
        return Result::failure(Code::InvalidArgument, "handshake nonce/output size");
    base64(nonce16, output24);
    return Result::success();
}

Result computeAccept(std::string_view key, std::span<char> output28) noexcept {
    if (key.size() != 24 || output28.size() < 28 || key[22] != '=' || key[23] != '=')
        return Result::failure(Code::InvalidArgument, "handshake key/output size");
    for (std::size_t i = 0; i < 22; ++i) if (alphabet.find(key[i]) == std::string_view::npos)
        return Result::failure(Code::InvalidArgument, "invalid base64 handshake key");
    if ((alphabet.find(key[21]) & 15U) != 0)
        return Result::failure(Code::InvalidArgument, "noncanonical base64 handshake key");
    const auto digest = handshakeSha1(key);
    base64(digest, output28);
    return Result::success();
}

Result validateUpgrade(std::string_view response, std::string_view expectedAccept,
                       std::span<const std::string_view> offeredProtocols,
                       FixedString<127>& selectedProtocol) noexcept {
    selectedProtocol.clear();
    if (expectedAccept.size() != 28) return Result::failure(Code::InvalidArgument, "invalid expected accept length");
    if (!response.ends_with("\r\n\r\n")) return protocol("incomplete HTTP upgrade response");
    const auto statusEnd = response.find("\r\n");
    if (statusEnd == std::string_view::npos) return protocol("missing HTTP status");
    const auto status = response.substr(0, statusEnd);
    if (!status.starts_with("HTTP/1.1 101 ") || !fieldValue(status)) return protocol("server rejected HTTP upgrade");
    bool upgraded = false, connected = false, accept = false, protocolSeen = false;
    FixedString<127> selected;
    std::size_t pos = statusEnd + 2;
    while (pos < response.size()) {
        const auto end = response.find("\r\n", pos);
        if (end == std::string_view::npos) return protocol("invalid header termination");
        const auto line = response.substr(pos, end - pos);
        pos = end + 2;
        if (line.empty()) {
            if (pos != response.size()) return protocol("bytes after HTTP headers");
            break;
        }
        const auto colon = line.find(':');
        if (colon == std::string_view::npos || !token(line.substr(0, colon))) return protocol("invalid header name or folding");
        const auto name = line.substr(0, colon);
        const auto rawValue = line.substr(colon + 1);
        if (!fieldValue(rawValue)) return protocol("invalid header value");
        const auto value = trim(rawValue);
        if (equalInsensitive(name, "upgrade")) {
            if (upgraded || !equalInsensitive(value, "websocket")) return protocol("invalid Upgrade header");
            upgraded = true;
        } else if (equalInsensitive(name, "connection")) {
            if (!connectionTokens(value, connected)) return protocol("invalid Connection token list");
        } else if (equalInsensitive(name, "sec-websocket-accept")) {
            if (accept || value != expectedAccept) return protocol("invalid Sec-WebSocket-Accept");
            accept = true;
        } else if (equalInsensitive(name, "sec-websocket-extensions")) {
            return Result::failure(Code::Unsupported, "unsolicited WebSocket extension");
        } else if (equalInsensitive(name, "sec-websocket-protocol")) {
            if (protocolSeen || !token(value)) return protocol("invalid subprotocol selection");
            protocolSeen = true;
            bool offered = false;
            for (auto candidate : offeredProtocols) if (candidate == value) { offered = true; break; }
            if (!offered || !selected.assign(value)) return protocol("unoffered or oversized subprotocol");
        }
    }
    if (!upgraded || !connected || !accept) return protocol("missing required upgrade headers");
    selectedProtocol = selected;
    return Result::success();
}
} // namespace websocket
