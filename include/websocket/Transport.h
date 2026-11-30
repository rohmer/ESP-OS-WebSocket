#pragma once
#include "Types.h"
namespace websocket {
enum class IoCode : std::uint8_t { Ok, Timeout, Closed, Error };
struct IoResult { IoCode code{IoCode::Ok}; std::size_t count{0}; };
// A single owner serializes access. Short counts, including progress with a
// Timeout, are valid; counts never exceed the supplied span. Zero timeout is a
// nonblocking attempt. The transport must outlive Client or disconnect().
class Transport {
public:
    virtual ~Transport() = default;
    virtual IoResult read(MutableBytes output, std::uint32_t timeoutMs) noexcept = 0;
    virtual IoResult write(Bytes input, std::uint32_t timeoutMs) noexcept = 0;
    virtual void close() noexcept = 0;
    [[nodiscard]] virtual bool isSecure() const noexcept = 0;
};
[[nodiscard]] Result randomBytes(MutableBytes output) noexcept;
[[nodiscard]] std::uint64_t monotonicMs() noexcept;
} // namespace websocket
