# ESP-OS WebSocket

Bounded C++20 RFC 6455 client and server for ESP-IDF and Windows/Linux. Text/binary messages,
fragment reassembly, automatic ping/pong, close handshakes and verified TLS are
provided without a background task. Firmware-owned allocations use Grasp.

- [API, configuration and memory contracts](docs/websocket.md)
- [Server, browser connections and WSS](docs/websocket-server.md)
- [Native and ESP-IDF examples](examples/README.md)
- [Tests](tests/README.md) and [recorded validation](tests/VALIDATION.md)
- [License](LICENSE.md) and [protocol references](SPECIFICATION.json)

Include `<WebSocket.h>` and `<websocket/SocketTransport.h>`. IDF applications
depend on component `websocket`; native consumers link `websocket::websocket`.
Project Creator's **WebSocket** checkbox adds the library and Grasp. TLS is
enabled by default in `SocketOptions`; native OpenSSL support is opt-in at build
time. `<websocket/SocketListener.h>` provides TCP/WSS listening and
`websocket::Server` upgrades each accepted stream. Plaintext requires explicit
connection permission. Server identity provisioning and connection limits are
application-owned.
