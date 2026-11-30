# Native browser-facing WebSocket echo server

The server uses a bounded `websocket::SocketListener` and one `Server` per
accepted connection. This example serves one peer at a time, with at most ten
accepted connections, a 60-second service window and a 15-second peer window. It
echoes text/binary and completes browser close handshakes. Production
applications can keep a fixed array of peer/transport owners and poll them.

```sh
cmake -S ESPOS/examples/websocket/server_native -B ESPOS/build/websocket-server-example -G Ninja
cmake --build ESPOS/build/websocket-server-example
python -m http.server 8000 --bind 127.0.0.1 --directory ESPOS/examples/websocket/browser
```

In another terminal:

```sh
ESPOS/build/websocket-server-example/websocket_server_example 127.0.0.1 8765 http://127.0.0.1:8000 --plaintext
```

Windows adds `.exe`. Open `http://127.0.0.1:8000`, set the browser URL to
`ws://127.0.0.1:8765/ws`, and connect. The exact page Origin is allowed; a page
opened at `http://localhost:8000` has a different Origin. The server offers
subprotocol `echo`, also used by the page. Origin filtering is separate from
user authentication; see the [server guide](../../docs/websocket-server.md).

For WSS, install OpenSSL 3 development files and enable the native TLS provider:

```sh
cmake -S ESPOS/examples/websocket/server_native -B ESPOS/build/websocket-server-example-tls -G Ninja -DWEBSOCKET_NATIVE_TLS=ON
cmake --build ESPOS/build/websocket-server-example-tls
ESPOS/build/websocket-server-example-tls/websocket_server_example 127.0.0.1 8766 http://127.0.0.1:8000 /protected/server-chain.pem /protected/server-key.pem
```

Use `wss://127.0.0.1:8766/ws` in the page. The certificate must cover the URL's
DNS/IP identity and chain to an issuer trusted by the browser. For development,
install only a dedicated test CA in the test browser/profile; a WSS connection
cannot display a certificate-bypass interstitial. No verification bypass is
provided. Serve the page over HTTPS when deploying on an HTTPS site; browsers
block plaintext `ws` as mixed active content.

Certificate and key are read from files, not command-line values. Keep private
keys outside the source/export tree. Key copies owned by the example/listener
are cleared on release; TLS providers own their own internal allocations. The
listener defaults to loopback in the library. Bind another interface explicitly
only when the application intends to accept connections there. Binding port 0
selects an ephemeral port and prints `READY PORT`.
