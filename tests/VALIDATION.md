# WebSocket validation

This records the client-only baseline. Current combined client/server, browser
and SDK results are in [SERVER_VALIDATION.md](SERVER_VALIDATION.md).

Recorded on **2026-11-26**. Reproduction commands are in [README.md](README.md).

## Final host results

| Configuration | Result |
| --- | --- |
| Windows, MSVC 19.51, Release | 8/8 CTests passed |
| Linux, GCC 15.2, ASAN and UBSAN, native OpenSSL 3.5.5 | 9/9 CTests passed; no sanitizer findings |

Production library sources compile without exceptions and with warnings as
errors. Tests keep Release assertions enabled. Windows evidence is
`ESPOS/build/websocket-windows-final.log` and `websocket-native/results.xml`.
Linux evidence is `ESPOS/build/websocket-linux-asan-final.log` and
`websocket-linux-asan/results.xml`.

The allocation-free codec passed 8,897,864 checks under GCC 15.2 with ASAN/UBSAN,
warnings as errors and exceptions disabled. Coverage includes all 1,112,064
Unicode scalar values, 20,000 randomized frame headers, independent handshake
vectors and malformed protocol inputs.

The client suite passed 859 checks including 128 ownership cycles, explicit
plaintext policy, malformed Upgrade/frames, short I/O, timeout progress,
message/frame bounds, required-PSRAM allocation failure and lifecycle errors.
The independent client edge suite passed 2,083 checks including 18 partial
receive/send cases, event-view preservation, interleaved Pong during fragmented
UTF-8 and Ping after initiating Close.

The independent Python wire peer passed seven actual TCP groups: normal
text/binary/control/close exchange, bad Upgrade proof, masked server frames,
nonminimal lengths, invalid UTF-8, unexpected continuation and oversized frames.
It computes HTTP accept independently and inspects client masking. Native TLS
passed five additional groups: trusted DNS and IP identity, untrusted issuer,
wrong IP identity and silent-handshake timeout. Test certificates are ephemeral;
all owned listeners, peers and client children terminate.

The actual shipped native example compiled and passed its finite echo/close
smoke test on both platforms. Package checks verified six public headers and
19 local documentation links across seven owned documents. Generated SDK managed
component docs are excluded from that inventory. Ten configure-only TLS
guard cases exercise both WebSocket/LwM2M include orders, repeated inclusion,
known fixed/backported providers and rejection of unsafe/unknown/ambiguous
inputs. The SDK input source remains unchanged.

Native TLS validation uses existing cached Ubuntu OpenSSL 3.5.5 development
headers under `.cache/vault-linux-deps/sysroot` and WSL's installed shared
libraries. Their paths are explicit in the disposable Linux CMake cache. The
component does not download or bundle OpenSSL.

## ESP-IDF builds

| Target, ESP-IDF 6.1 | Result |
| --- | --- |
| ESP32-S3 secure example | Full image compiled and linked, 962,336 bytes; 37% free in its selected application partition |
| ESP32-P4 secure example | Four component source objects and example main compiled; no final firmware link claimed |

The S3 disposable build sets the example host to loopback, retaining the actual
TLS/client path instead of allowing the unconfigured-placeholder early return
to eliminate it. Seven required APIs are present in the linked ELF. The example
uses a 16 KiB main stack and the full configured public CA bundle. It was not
flashed or connected to a physical network.

Both records include exact production source/object hashes and the selected
build-local SDK TLS object. The original SDK TLS source retains SHA-256
`1beac5da2dd0f99f626c81651e9cecb921eb9725a9f17624851802b8c6259ddc`;
the guarded copy is
`317c31eb7047bc955495fa60de423425df02ea6ccdf7a3ed7ae06f31d783f085`.
Evidence: `ESPOS/build/websocket-example-s3/validation.json`, its
`build-configured.log`, and `ESPOS/build/websocket-example-p4/validation.json`.
All owned SDK build and inspection processes stopped.

## Project Creator and integration

The rebuilt normal Project Creator passed 12/12 CTests, including 768 settings
combinations and WebSocket-only selection/export/regeneration checks. YAML
configuration tests passed 33/33. An actual UI screenshot verifies the eighth
application-library checkbox and automatic Grasp selection.

A fresh export through the rebuilt normal executable succeeded without manual
source refresh. Its 27 WebSocket production/guide/example files match the source
inventory, component tests are excluded, no private-key markers were found, and
WebSocket plus Grasp are the only selected application libraries. Other library
sources may be retained by the Creator's existing export policy for later use;
their dependencies remain off. No saved user settings were used or changed.

The existing workspace project has 28 integrated files verified, including the
shared LwM2M TLS guard update, with previous-byte backups. All 135 protected
application/settings files remain unchanged. The Visual Studio solution includes
40 library/example/doc/test browsing items and parses successfully. SDK-generated
target lockfiles and component test workspaces are excluded from application
integration.

Evidence is under `ESPOS/build/websocket-codec-standalone`,
`ESPOS/build/websocket-creator-qa`, `ESPOS/build/websocket-creator-tests.log`,
`ESPOS/build/project-creator/websocket-creator-results.xml` and
`ESPOS/build/websocket-config-tests.log`.
Fresh UI export evidence is
`ESPOS/build/websocket-creator-qa/final/export-verification.json` and
`libraries-generated.bmp`. Existing-project evidence is
`ESPOS/build/websocket-existing-project-proof.json`.

The actual exported minimal ESP32-S3 project also passed SDK configuration.
Its 61-component dependency closure includes WebSocket, Grasp, ESP-TLS, lwIP,
Mbed TLS and bundled FreeRTOS; unrelated application libraries, Wi-Fi and LVGL
are absent from the build closure. This check configures only; it does not claim
a generated-project firmware link. Source/overlay hashes and unchanged SDK input
are recorded in `ESPOS/build/websocket-creator-qa/final/sdk-configure-verification.json`.

## Scope

This profile is an HTTP/1.1 RFC 6455 client without negotiated extensions.
Certificate verification tests above exercise the native OpenSSL provider;
they do not claim a physical-device TLS exchange or WebSocket certification.
Physical networking, PSRAM performance and board latency have not been measured.
No board has been flashed. SDK provider memory retains the SDK allocator contract;
firmware-owned client/socket buffers and owners use Grasp.
