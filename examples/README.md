# WebSocket examples

- [Native TCP or verified TLS client](native/README.md), with an optional local
  Python echo fixture requiring only the standard library.
- [ESP-IDF verified TLS client](esp_idf/README.md), using application-configured
  networking and either a CA certificate or the SDK certificate bundle.
- [Native WebSocket/WSS server](server_native/README.md).
- [ESP-IDF browser-facing WSS server](server_esp_idf/README.md).
- [Browser text/binary console](browser/README.md), using the standard browser API.

See the [library guide](../docs/websocket.md) for limits and ownership.
These clients create no background worker or automatic reconnect loop.
