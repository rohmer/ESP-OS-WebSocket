# ESP-IDF WSS echo server

This standalone example accepts browser WebSocket connections at `/ws` on
port 8443. It echoes text/binary, serves one peer at a time for up to 15 seconds,
and stops after the configured service duration. It creates no automatic ESP-OS
boot service or library-owned worker. Select **WebSocket** in Project Creator
when adding the library to another application.

With the ESP-IDF environment active:

```sh
cd ESPOS/examples/websocket/server_esp_idf
idf.py set-target esp32s3
idf.py menuconfig
idf.py build
```

Choose networking under **Example Connection Configuration**, and the bind
address, port, page Origin and duration under **WebSocket server example**.
Choose `esp32p4` for a configured Ethernet board. TLS server support uses
`CONFIG_MBEDTLS_TLS_SERVER_AND_CLIENT=y`; the included defaults also enable
TLS 1.2 and a 16 KiB main stack. No separate `CONFIG_ESP_TLS_SERVER` option is
required by the tested SDK.

## Factory server identity

Provision two **blob** entries in NVS namespace `ws_server`: `cert` containing
the server certificate chain PEM, and `key` containing its unencrypted private
key PEM. Each entry is bounded to 8,192 bytes. Include a final NUL or omit it;
the listener copies and terminates its own PEM storage. The application opens
the namespace read-only and refuses to start networking if either entry is
missing. It never creates an example identity or erases NVS on error.

Use your existing factory provisioning process. For an isolated factory image,
the SDK NVS partition generator can consume an operator-owned CSV outside the
source tree:

```csv
key,type,encoding,value
ws_server,namespace,,
cert,file,binary,/protected/server-chain.pem
key,file,binary,/protected/server-key.pem
```

Generate into a protected output directory, choosing the size from your actual
partition table. Such an image **contains the private key**. Loading it into an
existing NVS partition replaces its other data; integrate the entries into your
approved factory image rather than overwriting an application's live partition.
No provisioning or flash command runs automatically. Apply application-owned
at-rest protection such as NVS/flash encryption; the example does not enable or
enforce it. Keep private files and generated NVS images outside source/export
directories. Identity bytes are not logged, and application/listener-owned key
copies are cleared on release.

## Browser connection

Serve the [browser page](../browser/README.md) at the exact configured Origin,
for example `http://127.0.0.1:8000`, then connect to
`wss://DEVICE_DNS_NAME:8443/ws`. The certificate must contain that DNS/IP identity
and chain to a CA trusted by the browser. An HTTPS page needs WSS; the browser
will not offer a WSS certificate-bypass dialog. Origin filtering prevents an
unlisted browser origin, but is not user authentication. Supply the library's
authorization callback/session policy for authenticated applications.

The server does not verify client certificates; certificate validity/trust of
the server is checked by the browser using its clock. Initialize a reliable
device clock if your additional application policy needs it. The example starts
networking before SDK random-number use; non-radio configurations must satisfy
the target's hardware RNG entropy prerequisites. TLS failure never enables a
plaintext listener. See the [server guide](../../docs/websocket-server.md).
