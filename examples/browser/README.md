# Browser demo

Serve `index.html` through a local HTTP server for development, or HTTPS in a
deployment. The page uses the browser's native `WebSocket` API and subprotocol
`echo`. It displays text and binary echoes using `textContent`, without remote
scripts or HTML interpretation of received data.

See the [native server](../server_native/README.md),
[ESP-IDF server](../server_esp_idf/README.md) and
[server guide](../../docs/websocket-server.md) for endpoint, Origin and WSS
certificate setup. The page cannot disable browser certificate checks or set
arbitrary HTTP authentication headers. Configure authorization at the server
using the application callback and your chosen session/token policy.
