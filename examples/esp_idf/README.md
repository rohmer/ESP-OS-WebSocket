# ESP-IDF WebSocket TLS echo client

This standalone C++20 example uses the included WebSocket and Grasp components,
ESP-TLS, and ESP-IDF's `protocol_examples_common` networking helper. It makes one
verified `wss` connection to an operator-configured echo endpoint, sends text,
checks its echo and completes the WebSocket close handshake. It does not
automatically run as part of ESP-OS boot or create a library worker task.

With the ESP-IDF environment active:

```sh
cd ESPOS/examples/websocket/esp_idf
idf.py set-target esp32s3
idf.py menuconfig
idf.py build
idf.py -p YOUR_SERIAL_PORT flash monitor
```

Select networking under **Example Connection Configuration** and the endpoint
under **WebSocket example**. The placeholder `server.example.invalid` prevents
an accidental connection before setup. ESP32-P4 can use its configured Ethernet
networking; choose `esp32p4` when building for that target.

The default trust source is the SDK certificate bundle. For a private CA, choose
**Custom public CA PEM** and provide `main/trusted_ca.pem`; CMake embeds it with
its trailing NUL. This file is a public trust anchor, not a device private key.
The transport copies CA data through connection teardown. CA trust and the
configured peer identity are verified; verification cannot be disabled. There
is no TLS-to-plaintext fallback.

Certificate validity requires a valid clock. This demo attempts a finite SNTP
synchronization before TLS when the clock is unset. Production devices should
apply their own trusted-time policy. Network/Wi-Fi setup precedes the client's
SDK random-number calls; applications using another initialization sequence
must satisfy the SDK entropy prerequisites. The included defaults give the
main task a 16 KiB stack and enable the certificate bundle and TLS 1.2.

`WEBSOCKET_ESP_EXAMPLE_OK` confirms the expected echo and close reply. A missing
echo or Close times out; earlier failures close through RAII. Payload contents
and credentials are not logged. NVS errors do not trigger an erase fallback.
After the demo, the application disconnects the network helper. Polling and
transport use are serialized in the main task; a retained event payload must be
copied before the next poll. See the [API guide](../../docs/websocket.md).
