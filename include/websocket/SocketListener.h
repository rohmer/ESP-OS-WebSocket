#pragma once
#include "Transport.h"
#include <Grasp.h>

namespace websocket {
struct ListenerOptions {
    std::string_view bindAddress{"127.0.0.1"}; // Numeric address; 0.0.0.0 / :: expose interfaces.
    std::uint16_t port{443}; // Zero requests an ephemeral port, returned by localPort().
    bool secure{true};
    std::string_view certificatePem{}; // Leaf followed by optional intermediates.
    std::string_view privateKeyPem{}; // Unencrypted PEM. Never logged or embedded by the library.
    std::uint16_t backlog{4};
    std::uint32_t handshakeTimeoutMs{5000};
};
struct AcceptedTransportImpl;
struct SocketListenerImpl;

// An accepted stream has its own socket, TLS state and provider references.
// It can outlive the listener. One actor serializes each accepted connection.
class AcceptedTransport final : public Transport {
    friend class SocketListener;
    grasp::UniquePtr<AcceptedTransportImpl> impl_;
public:
    AcceptedTransport() noexcept;
    ~AcceptedTransport() noexcept override;
    AcceptedTransport(const AcceptedTransport&)=delete;
    AcceptedTransport& operator=(const AcceptedTransport&)=delete;
    AcceptedTransport(AcceptedTransport&&) noexcept;
    AcceptedTransport& operator=(AcceptedTransport&&) noexcept;
    [[nodiscard]] bool connected() const noexcept;
    [[nodiscard]] bool isSecure() const noexcept override;
    IoResult read(MutableBytes output,std::uint32_t timeoutMs) noexcept override;
    // A partial/incomplete TLS write timeout closes the session. Read timeouts
    // preserve it. A custom transport must obey the same stream contract.
    IoResult write(Bytes input,std::uint32_t timeoutMs) noexcept override;
    void close() noexcept override;
};

// A listener accepts TCP and, when secure, completes the server TLS handshake.
// timeoutMs bounds waiting for a TCP peer; handshakeTimeoutMs separately bounds
// TLS setup. Failure discards that peer and keeps the listener available.
class SocketListener {
    grasp::UniquePtr<SocketListenerImpl> impl_;
public:
    SocketListener() noexcept;
    ~SocketListener() noexcept;
    SocketListener(const SocketListener&)=delete;
    SocketListener& operator=(const SocketListener&)=delete;
    SocketListener(SocketListener&&) noexcept;
    SocketListener& operator=(SocketListener&&) noexcept;
    [[nodiscard]] Result open(const ListenerOptions& options) noexcept;
    [[nodiscard]] Result accept(AcceptedTransport& output,std::uint32_t timeoutMs=0) noexcept;
    void close() noexcept;
    [[nodiscard]] bool isOpen() const noexcept;
    [[nodiscard]] std::uint16_t localPort() const noexcept;
    [[nodiscard]] static bool tlsAvailable() noexcept;
};
} // namespace websocket
