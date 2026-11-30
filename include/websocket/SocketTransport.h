#pragma once
#include "Transport.h"
#include <Grasp.h>

namespace websocket {
struct SocketOptions {
    std::string_view host{"localhost"}; // DNS name or unbracketed numeric address.
    std::uint16_t port{443};
    bool secure{true};
    std::uint32_t connectTimeoutMs{10000};
    // PEM text, with or without a final NUL. Copied for SDK TLS lifetime.
    // Native TLS uses system roots when empty; SDK requires PEM or its bundle.
    std::string_view caPem{};
    bool useCertificateBundle{false}; // ESP-IDF only; requires SDK bundle support.
};
struct SocketTransportImpl;

// One caller serializes all operations. TLS verifies peer trust and identity;
// failures never fall back to plaintext. Native TLS is an optional OpenSSL 3
// build feature. ESP-IDF uses ESP-TLS. Socket/TLS waits have deadlines; the
// platform resolver may block separately while resolving a hostname.
class SocketTransport final : public Transport {
    grasp::UniquePtr<SocketTransportImpl> impl_;
public:
    SocketTransport() noexcept;
    ~SocketTransport() noexcept override;
    SocketTransport(const SocketTransport&)=delete;
    SocketTransport& operator=(const SocketTransport&)=delete;
    SocketTransport(SocketTransport&&) noexcept;
    SocketTransport& operator=(SocketTransport&&) noexcept;
    [[nodiscard]] Result open(const SocketOptions& options = {}) noexcept;
    [[nodiscard]] bool connected() const noexcept;
    [[nodiscard]] static bool tlsAvailable() noexcept;
    IoResult read(MutableBytes output, std::uint32_t timeoutMs) noexcept override;
    // A TLS write timeout closes the session: retrying different plaintext
    // after an incomplete TLS record is not permitted. Read timeouts preserve it.
    IoResult write(Bytes input, std::uint32_t timeoutMs) noexcept override;
    void close() noexcept override;
    [[nodiscard]] bool isSecure() const noexcept override;
};
} // namespace websocket
