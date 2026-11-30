# Native WebSocket client

Build with CMake 3.22+, a C++20 compiler and the included Grasp component:

```sh
cmake -S ESPOS/examples/websocket/native -B ESPOS/build/websocket-example -G Ninja
cmake --build ESPOS/build/websocket-example
```

Start the finite loopback fixture in one terminal, then the client in another:

```sh
python ESPOS/examples/websocket/native/echo_server.py --port 8765
ESPOS/build/websocket-example/websocket_example 127.0.0.1 8765 /echo --plaintext
```

Windows adds `.exe`. The server fixture accepts one local connection, echoes a
message and exits after the close handshake. It uses only Python's standard
library. The client reports `WEBSOCKET_EXAMPLE_OK` after verifying both echo and
graceful close. Plaintext requires the explicit `--plaintext` argument.

For `wss`, enable the optional OpenSSL 3 provider at configuration time:

```sh
cmake -S ESPOS/examples/websocket/native -B ESPOS/build/websocket-example-tls -G Ninja -DWEBSOCKET_NATIVE_TLS=ON
cmake --build ESPOS/build/websocket-example-tls
ESPOS/build/websocket-example-tls/websocket_example your-server.example 443 /echo /protected/trusted-ca.pem
```

Replace the placeholder with your own configured WebSocket echo endpoint. The
optional final argument is a CA PEM filename, bounded to 65,536 bytes; omitting
it uses OpenSSL's configured system trust roots. Certificate trust and DNS/IP
identity are verified. There is no switch to disable verification, and TLS
failure never retries with plaintext. Hosts are unbracketed DNS names or numeric
IP addresses; the example constructs the correct bracketed HTTP Host for IPv6.

The library creates no worker. The example calls `poll` for at most ten seconds
waiting for its text echo, then waits at most five seconds for the peer Close.
Transport and client are serialized on the main thread; event payloads are
consumed before the next poll. Socket and TLS waits are bounded, but OS DNS
resolution may block separately. See the [library guide](../../docs/websocket.md).
