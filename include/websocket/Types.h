#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>

namespace websocket {
using Bytes = std::span<const std::uint8_t>;
using MutableBytes = std::span<std::uint8_t>;
enum class Code : std::uint8_t {
    Ok, NeedMore, Timeout, Closed, InvalidArgument, NotConnected, InvalidState,
    ProtocolError, Unsupported, MessageTooLarge, NoMemory, TransportError,
    TlsError, InsecureTransport, EntropyError,
};
struct Result {
    Code code{Code::Ok};
    const char* message{"ok"};
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return code == Code::Ok; }
    [[nodiscard]] static constexpr Result success() noexcept { return {}; }
    [[nodiscard]] static constexpr Result failure(Code code, const char* message) noexcept {
        return {code, message};
    }
};
template<std::size_t Capacity> class FixedString {
    std::array<char, Capacity + 1> data_{};
    std::size_t size_{0};
public:
    [[nodiscard]] bool assign(std::string_view value) noexcept {
        if (value.size() > Capacity || value.find('\0') != std::string_view::npos) return false;
        if (!value.empty()) std::memmove(data_.data(), value.data(), value.size());
        size_ = value.size(); data_[size_] = '\0'; return true;
    }
    void clear() noexcept { size_ = 0; data_[0] = '\0'; }
    [[nodiscard]] const char* c_str() const noexcept { return data_.data(); }
    [[nodiscard]] std::string_view view() const noexcept { return {data_.data(), size_}; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }
};
[[nodiscard]] inline Bytes bytes(std::string_view value) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(value.data()), value.size()};
}
[[nodiscard]] inline std::string_view text(Bytes value) noexcept {
    return {reinterpret_cast<const char*>(value.data()), value.size()};
}
enum class Opcode : std::uint8_t { Continuation=0, Text=1, Binary=2, Close=8, Ping=9, Pong=10 };
} // namespace websocket
