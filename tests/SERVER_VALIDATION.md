# WebSocket server validation

Recorded on **2026-11-26**. The server extends the existing tested
[client engine](VALIDATION.md), with role-specific masking, HTTP Upgrade and
TCP/WSS acceptance. Reproduction commands are in [README.md](README.md), and
the supported profile is described in the [server guide](../docs/websocket-server.md).

## Final host results

| Configuration | Result |
| --- | --- |
| Windows, MSVC 19.51, OpenSSL 3.5.7 | 17/17 CTests passed, including actual Chrome WS and WSS |
| Linux, GCC 15.2, OpenSSL 3.5.5, ASAN/UBSAN | 15/15 CTests passed; no sanitizer findings |
| Rebuilt normal Project Creator | 12/12 CTests passed |

Production C++ compiles without exceptions and with warnings as errors. Release
test assertions remain active. Final host logs are
`ESPOS/build/websocket-server-windows-final.log` and
`ESPOS/build/websocket-server-linux-final.log`; corresponding JUnit reports are
`ESPOS/build/websocket-server-windows-tls/results.xml` and
`ESPOS/build/websocket-linux-asan/results.xml`.

Coverage includes all prior client/codec regressions, plus:

- 1,464 server checks: strict HTTP/Host/key/version/body handling, Origin and
  authorization, subprotocols/extension offers, bounded errors, coalesced
  Upgrade/frames, role masking, UTF-8, controls, seven partial receive/send cases,
  required-PSRAM allocation failure and 128 ownership cycles.
- 1,872 listener checks: real TCP, two simultaneous peers, independent accepted
  lifetimes, moves, nonblocking timeouts and 64 lifecycle cycles.
- Nine independent Python server-wire groups and five strict WSS groups covering
  trusted DNS/IP identities, untrusted issuer, wrong hostname and a silent TLS
  handshake. Client TLS/wire and ten shared-provider guard groups also pass.
- The shipped native server example serves ten owned peers with text, binary,
  Ping/Pong and normal Close, in both plaintext and verified TLS configurations.

## Actual browser

Google Chrome **158.0.8127.88** runs the shipped HTML through its native
`WebSocket` API. Tests drive Connect, text, binary and Disconnect controls and
verify subprotocol `echo`, matching payloads, automatic Pong and normal 1000
closure. Both WS and WSS pass. All owned HTTP, WebSocket and Chrome children stop;
Windows browser children are contained in a kill-on-close job, with bounded CDP
and cleanup deadlines and checked temporary-directory removal.

WS uses unmodified browser security policy. WSS grants a temporary exception
only for the ephemeral fixture certificate's exact SPKI in a disposable profile;
it does not install a CA or modify system/browser account trust stores. This
browser test demonstrates WSS transport/API interoperability. Separate Python
TLS tests verify normal CA and peer-identity acceptance/rejection without that
exception. Results print `fixture_spki_trust_exception=1` for this browser case
and `WEBSOCKET_BROWSER_CLEANUP_OK owned_children_stopped=1` for both cases.

## SDK builds

| ESP-IDF 6.1 target | Result |
| --- | --- |
| ESP32-S3 WSS server example | Full image linked, 890,000 bytes; 42% free in its selected application partition |
| ESP32-P4 | Seven component objects and example main compiled; no final firmware link claimed |

The S3 ELF retains nine required live server/listener/shared-engine/ESP-TLS API
symbols. Runtime NVS identity loading keeps the actual WSS path present without
embedding or provisioning a device key. Both target records match current
production-source hashes and selected SDK TLS hardening object. The external
SDK remains unchanged. Evidence is
`ESPOS/build/websocket-server-example-s3/validation.json` and
`ESPOS/build/websocket-server-example-p4/validation.json`.

## Project Creator and existing project

The normal executable exports 44 source-exact WebSocket production, guide and
example files with ownership fingerprints. Actual UI regeneration of a prior
client-only project replaces 32 owned/legacy files with exact previous-byte
backups. Customized guide/example files and application files remain unchanged.
Unit tests also reject customized protocol code before project mutation and
adopt only exact published LF/CRLF legacy fingerprints. The generator has a
300-second test budget for the expanded upgrade scenarios; the final test took
166 seconds using a short workspace TMP/TEMP directory for Windows path limits.

Actual generated minimal S3 SDK configuration has 61 dependencies, TLS server
and client roles enabled, and no unrelated application-library selections.
Evidence is under `ESPOS/build/websocket-server-creator-qa`:
`export-verification.json`, `regeneration-verification.json`,
`sdk-configure-verification.json` and `creator-tests-verification.json`.

Existing-project integration verifies 45 files with previous-byte backups and
preserves all 135 protected application/settings files. Its record is
`ESPOS/build/websocket-server-existing-project-proof.json`. The Visual Studio
solution includes 63 WebSocket browsing items plus the Creator upgrade helper
and legacy fixture.

## Scope

No board was flashed, no factory identity was seeded, and no physical network
was used. SDK certificate-server runtime, physical latency and PSRAM behavior
remain unmeasured. This profile provides HTTP/1.1 WebSocket without negotiated
extensions, mutual TLS, HTML hosting or a certification claim. Application code
owns networking, identity provisioning, authorization and connection limits.
