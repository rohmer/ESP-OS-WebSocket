# WebSocket client

For browser-facing listeners, see the [WebSocket server guide](websocket-server.md).

ESP-OS includes an optional C++20 [WebSocket library](../README.md)
implementing the client side of [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html).
It supports HTTP/1.1 Upgrade, text/binary messages, fragmentation, automatic
ping replies, unsolicited pong events and the close handshake. The implementation
has no downloaded or vendored dependency. ESP-IDF provides ESP-TLS for WSS;
desktop builds optionally use an installed OpenSSL 3.

## Add it to a project

Select **WebSocket** in Project Creator's Libraries group, or configure:

```yaml
libraries:
  websocket: true
```

Grasp is included automatically. Wi-Fi is a separate selection; applications
can use another configured network interface. The library creates no background
task and does not connect automatically at boot. Generated projects include
the component, this guide and [examples](../examples/README.md).
Existing projects can enable it through Project Creator regeneration.

For an ESP-IDF component using the public API, add `websocket` to `REQUIRES`.
Native CMake consumers call `add_subdirectory()` on `components/websocket` and
link `websocket::websocket`.

## Connect and exchange messages

Initialize the network interface and, for certificate verification, the system
clock before connecting. Supply the intended server name and a trusted CA PEM
from application storage (or enable ESP-IDF's certificate bundle and set
`useCertificateBundle=true` instead of supplying PEM):

```cpp
#include <WebSocket.h>
#include <websocket/SocketTransport.h>

websocket::SocketTransport socket; // Must outlive Client.
websocket::SocketOptions endpoint;
endpoint.host = "echo.example.com";
endpoint.port = 443;
endpoint.secure = true;
endpoint.caPem = trustedCaPem; // application-owned std::string_view
auto result = socket.open(endpoint);
if (!result) return;

websocket::Config config;
config.host = "echo.example.com"; // HTTP Host, include nondefault :port
config.target = "/messages?device=01";
websocket::Client client;
result = client.connect(socket, config);
if (!result) return;
result = client.sendText("Hello from ESP-OS");
if (!result) return;

websocket::Event event;
result = client.poll(event, 100);
if (result && event.type == websocket::EventType::Text) {
    consumeText(websocket::text(event.payload)); // application function
} else if (!result && result.code != websocket::Code::Timeout) {
    handleConnectionError(result); // application function
}
// Continue polling from the same task; see the complete examples for cleanup.
```

`Config::host` is an HTTP authority, not a URL. `SocketOptions::host` is a DNS
name or unbracketed numeric address. For IPv6 the HTTP authority uses brackets,
for example `[::1]:8765`. `target` begins with `/` and includes any query;
percent-encode spaces/non-ASCII characters and omit the fragment. Redirects,
proxy negotiation and HTTP authentication are application responsibilities;
this version has no arbitrary request-header API.

`Config::origin` optionally sets Origin. Up to eight unique subprotocol tokens
can be offered using `protocols`. Inspect `selectedProtocol()` after connection.
A server may select one offered protocol or none. An unsolicited protocol or
extension is rejected. Compression and other extensions are not negotiated.

## Security and transport

`SocketOptions` defaults to TLS on port 443. ESP-IDF requires exactly one trust
source: a CA PEM or its configured certificate bundle. Chain and peer identity
verification stay enabled. Native TLS uses a supplied CA PEM or system roots;
enable it at configuration with `-DWEBSOCKET_NATIVE_TLS=ON` and provide OpenSSL 3.
Without that feature, a native secure connection returns `Unsupported`.
TLS failure never retries as plaintext. See the SDK's
[ESP-TLS verification contract](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/protocols/esp_tls.html).

For an isolated plaintext server, set `SocketOptions::secure=false`, the desired
port, and `Config::allowInsecurePlaintext=true`. The two choices are explicit;
neither is inferred from a connection failure. A custom `Transport` can supply
another verified stream. Its `isSecure()` must truthfully report verified
security; a boolean assertion by an untrusted adapter cannot establish trust.

Each handshake nonce and client-frame mask uses OS cryptographic randomness
on desktops and `esp_fill_random` on ESP-IDF. Applications must satisfy the
SDK's [hardware RNG entropy conditions](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/random.html) (normally supplied by an active radio or
another enabled hardware entropy source). There is no predictable PRNG fallback.
SHA-1 is used only for the RFC's HTTP accept proof, not for credentials or
password storage. WebSocket masking is not encryption.

The tested ESP-IDF 6.1 provider is Mbed TLS 4.1.0. A guarded build-local copy
applies its upstream EMS error-return fix for
[CVE-2026-50581](https://mbed-tls.readthedocs.io/en/latest/security-advisories/mbedtls-security-advisory-2026-07-extended-master-secret-calculation-failure-ignored/).
The installed SDK is not modified. Verified fixed 4.1.1+ sources need no patch;
unknown versions/layouts fail configuration instead of applying an unchecked
edit. WebSocket and LwM2M reuse the same verified provider when both are enabled.
Build provenance is recorded under the component's `sdk-websocket-tls-hardening` directory.
This targeted backport does not replace normal SDK security maintenance.

## Limits, memory and ownership

| Config option | Default | Allowed |
| --- | --- | --- |
| `maxFrameBytes` | 4,096 | 125 to 1 MiB |
| `maxMessageBytes` | 16,384 | 1 byte to 16 MiB |
| `maxHeaderBytes` | 4,096 | 256 to 65,536 |
| `timeoutMs` | 5,000 | positive milliseconds |
| `placement` | `PreferExternal` | Grasp placement |

Client owns two Grasp buffers sized to the frame and message limits. During
connect it temporarily owns another buffer sized to the header limit, then
releases it. The defaults therefore reserve 20 KiB while connected and an
additional 4 KiB during Upgrade, plus fixed object/control storage. Socket,
TLS and SDK allocations are additional and retain their provider's allocator
contracts. `RequireExternal` fails instead of falling back if PSRAM is unavailable.
No unbounded message queue exists.

One task/actor serializes each client and transport, including destruction.
The client borrows the transport but closes it on disconnect, destruction or
fatal protocol/I/O errors. Do not destroy the transport first. Configuration
views are needed only during `connect()`. Event payload views last until the
next `poll()`, `connect()`, `disconnect()` or destruction; copy before retaining
or passing to another task. No user callbacks run inside the library.

Sending a message larger than the frame limit automatically produces a first
text/binary frame and continuation frames, with a fresh mask per frame. Message
and UTF-8 checks occur before sending. Incoming fragments are reassembled up to
the configured message limit; UTF-8 is validated across fragment boundaries.
Invalid/reserved frames, masked server frames and nonminimal length encodings
are rejected. Unsupported extensions require RSV bits to stay zero.

## Polling, errors and shutdown

Call `poll(event, timeoutMs)` regularly to receive messages and service ping/
close traffic. Timeout is nonfatal and preserves partial headers, payloads and
fragmented messages. Zero timeout attempts nonblocking I/O. A poll processes at
most 32 frames, so a continuous control-frame stream cannot monopolize the actor.
Timeout can also indicate that service budget was exhausted.

The I/O deadline applies to each Upgrade/send/poll operation. Socket connection
and TLS handshake use `SocketOptions::connectTimeoutMs`; hostname resolution can
block separately according to platform policy. A protocol error may spend up to
100 additional milliseconds attempting its close notification before tearing
down. A partial frame write fails the connection because retrying it as a new
message would corrupt stream framing. There is no automatic reconnect, message
replay or delivery acknowledgement.

`close(code, reason)` starts the close handshake and changes state to `Closing`.
Continue polling until `EventType::Closed`, or use an application deadline and
call `disconnect()` if the peer does not answer. `disconnect()` releases storage
and closes immediately. A peer close is echoed automatically; EOF without a
close handshake returns `Closed` with local event code 1006. An empty peer close
uses local code 1005. Neither local-only status is transmitted.

See the [test instructions](../tests/README.md) and
[validation record](../tests/VALIDATION.md) for reproducible
checks and measured scope. The separate Server API shares this message engine.
HTTP/2 extended-CONNECT and negotiated extensions are outside this profile.
