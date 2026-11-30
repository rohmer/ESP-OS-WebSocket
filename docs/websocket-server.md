# WebSocket server and browser connections

The optional ESP-OS WebSocket library provides an HTTP/1.1 RFC 6455 server as
well as its [client API](websocket.md). `SocketListener` accepts TCP or TLS
streams; one `Server` instance upgrades and services each accepted connection.
The application chooses when to listen and how many connections to keep.
No worker task, global listener or automatic boot service is installed.

## Enable and initialize

Select **WebSocket** in Project Creator, or set `libraries.websocket: true` in
YAML. Grasp is included automatically. Current generated projects enable the
SDK's `CONFIG_MBEDTLS_TLS_SERVER_AND_CLIENT=y` and TLS 1.2 defaults. The library
does not enable Wi-Fi automatically; initialize your chosen network interface
before opening a listener. An established `sdkconfig` can override defaults;
check its TLS role when upgrading an existing project.

For a standalone ESP-IDF application depend on `websocket`, use C++20, and enable
the same server/client TLS role in menuconfig. If the SDK TLS server backend is
disabled, secure listener startup returns `Unsupported`. Native WSS requires
`-DWEBSOCKET_NATIVE_TLS=ON` with an installed OpenSSL 3 provider. Plain TCP remains
available without OpenSSL.

## Accept a browser

```cpp
#include <WebSocket.h>
#include <websocket/SocketListener.h>
#include <array>

websocket::SocketListener listener;
websocket::ListenerOptions endpoint;
endpoint.bindAddress = "0.0.0.0"; // Explicitly listen on device interfaces.
endpoint.port = 443;
endpoint.secure = true;
endpoint.certificatePem = provisionedCertificatePem;
endpoint.privateKeyPem = provisionedPrivateKeyPem;
auto result = listener.open(endpoint);
if (!result) return;

websocket::AcceptedTransport socket; // Must outlive this Server.
websocket::Server server;
result = listener.accept(socket, 1000);
if (!result) return; // Timeout is an ordinary no-connection result.

const std::array<std::string_view,1> origins{"https://console.example.com"};
const std::array<std::string_view,1> protocols{"espos-control"};
websocket::ServerConfig config;
config.target = "/ws";
config.allowedOrigins = origins;
config.protocols = protocols;
config.requireProtocol = true;
result = server.accept(socket, config);
if (!result) return;

websocket::Event event;
result = server.poll(event, 100);
if (result && event.type == websocket::EventType::Text) {
    result = server.sendText(websocket::text(event.payload)); // Example echo.
}
// Continue polling this connection from the same actor, then close/disconnect.
```

In a page served from the permitted Origin:

```js
const socket = new WebSocket("wss://device.example.com/ws", "espos-control");
socket.binaryType = "arraybuffer";
socket.onopen = () => socket.send("Hello from the browser");
socket.onmessage = event => console.log(event.data);
```

The WebSocket library does not serve HTML, REST routes or ordinary HTTP pages.
The [browser example](../examples/browser/README.md) can be served by
a separate HTTP server, and the [native](../examples/server_native/README.md)
and [ESP-IDF](../examples/server_esp_idf/README.md) examples supply the
WebSocket endpoint. A custom `Transport` can also provide a stream accepted by
another application-owned server.

## Browser policy and authorization

`ServerConfig::target` is an exact path plus query match. `/ws` accepts `/ws`,
while `/ws?x=1` requires that exact configured target. `expectedHost` optionally
requires an exact HTTP Host value, including the port when present. The server
requires GET, HTTP/1.1, Host, version 13 and a valid Upgrade/key handshake.

The default Origin policy rejects absent or unlisted Origins. Configure exact
values such as `http://127.0.0.1:8000` or `https://console.example.com`; scheme,
hostname and port matter. `allowAnyOrigin` explicitly permits any present
Origin. `allowMissingOrigin` separately permits non-browser clients without
that header. Avoid wildcard or missing-Origin permission for a private browser
control interface. Browsers set Origin themselves; a raw network client can
forge it, so an Origin allowlist is not user or device authentication.

Set `authorize` and `authorizeContext` for an additional application check before
the 101 response. The callback receives `UpgradeRequest` views containing target,
Host, Origin, offered protocols and the request headers. Return false to reject
with HTTP 403. Header values remain untrusted input. Views last only for the
callback; copy any retained data. Do not reenter or destroy this Server or its
transport from the callback. The callback must finish promptly; its own work
cannot be interrupted by an I/O timeout. No credential parser, account store or
authentication bypass is built into the library.

Subprotocols are selected in server preference order from the client's offered
tokens. `requireProtocol` rejects requests with no common protocol; otherwise
the server may select none. Browser extension offers, including compression,
are validated but not negotiated. Data RSV bits therefore remain zero.
Malformed requests, denied Origins, wrong targets and unsupported versions
receive bounded HTTP errors before the stream closes; version rejection
advertises version 13. Invalid input is not reflected into error responses.

## WSS identity and trust

`ListenerOptions` defaults to TLS on port 443 and loopback binding. Set an
interface binding explicitly for LAN clients. A secure listener requires a
public certificate chain PEM and its matching unencrypted private-key PEM.
The backend parses and checks the identity at startup; incorrect or missing
identity data fails instead of opening plaintext. Each PEM is limited to 65,536
bytes; backlog is 1 through 64 and handshake timeout must be positive. The application provisions the
identity and protects its storage; the SDK example reads it from NVS and never
prints the key. Do not commit or export device private keys.

Each accepted secure connection owns the state it needs, so closing or
reconfiguring the listener does not invalidate existing connections. Native
TLS state uses the provider's lifetime/reference APIs. Firmware-owned credential
copies use Grasp and private-key copies are wiped before release. Cryptographic
providers retain their own allocation/secret-cleanup contracts.

Browsers must trust the issuing CA and the certificate must match the device's
DNS name or IP SAN. Use a properly provisioned certificate/CA for deployments.
The library cannot disable a browser's trust checks. Serve an HTTPS page with a
WSS endpoint; browsers can block insecure `ws://` from HTTPS pages and may apply
local-network access policy. A self-signed certificate needs explicit test trust
setup outside the application. Test fixtures use temporary certificates and do
not change system trust stores.

The listener authenticates the server to its TLS peers. It does not request
client certificates or implement mutual TLS in this profile. Apply application
authorization for access control. ESP-IDF's RNG entropy prerequisites and the
shared SDK TLS hardening described in the [client guide](websocket.md) apply.

## Limits, lifecycle and memory

`ServerConfig` uses the client's bounded frame-payload, message and header
limits: defaults 4 KiB, 16 KiB and 4 KiB. A connected Server owns the frame/message
buffers through Grasp; Upgrade temporarily needs header/response storage.
`placement` chooses internal RAM or PSRAM policy for these buffers. Socket/TLS
contexts, credential copies and SDK memory are additional. There is no message
queue or unbounded connection registry.

`SocketListener::accept()` waits up to its accept timeout for a TCP peer; a
selected WSS peer then uses the separate `handshakeTimeoutMs` deadline. A failed
or silent TLS client does not close the listener. `Server::accept()` has its own
bounded HTTP Upgrade timeout. A slow peer can occupy this serialized accept
actor until its applicable deadlines; use a fixed worker pool if your
application needs concurrent handshakes. The listen backlog is not a connection
or memory limit for accepted peers.

Own one `AcceptedTransport` and `Server` per active peer, for example in a fixed
array. Serialize every operation for each pair; do not call accept/poll/send on
the same owner concurrently. Service active connections fairly and choose a
fixed application connection limit. Listener close stops new accepts while
accepted transports remain independent. A Server closes its borrowed accepted
transport on rejection, fatal error, disconnect or destruction.

The shared engine requires masked client frames and emits unmasked server
frames. It reassembles text/binary fragments, validates UTF-8, automatically
replies to Ping (including during an initiated close), and echoes peer Close.
Sending while a partial message is being received preserves its bytes. Event
payload views last until the next poll/connect/accept/disconnect or destruction;
copy before retaining them. Sending an event payload directly is supported.

Timeout during polling is nonfatal and preserves partial receive state. A
partial failed write closes the connection to preserve framing. Start a graceful
shutdown with `close()` and keep polling until Closed; use an application
deadline then `disconnect()` if the peer remains silent. Protocol errors may
spend up to 100 ms attempting a close notification before teardown. There is no
automatic reconnect or replay of application actions.

See [tests](../tests/README.md) and
[server validation](../tests/SERVER_VALIDATION.md) for actual
host/browser/SDK evidence and its scope.
