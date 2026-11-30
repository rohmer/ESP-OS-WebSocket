# WebSocket tests

Tests use owned loopback listeners and terminate their own children. They do not
need a public service, hardware connection or downloaded dependency. Python 3,
CMake 3.22+, Ninja and a C++20 compiler are required. Production code compiles
without C++ exceptions. Assertions stay enabled in Release tests.

Windows, with Visual Studio C++ desktop tools installed:

```powershell
./ESPOS/components/websocket/tests/run_native.ps1 -Jobs 3
```

Linux/macOS from a configured toolchain:

```sh
python3 ESPOS/components/websocket/tests/run_native.py --jobs 3
```

For Linux sanitizers plus verified native TLS (installed OpenSSL 3 development
files and the `openssl` command required):

```sh
python3 ESPOS/components/websocket/tests/run_native.py --sanitizers --tls --build-dir ESPOS/build/websocket-linux-asan
```

Use `--build-dir` for isolated output. `results.xml` is a CTest JUnit report;
`Testing/Temporary/LastTest.log` contains test stdout. No dependency is fetched
by configuration or compilation. The Python TLS peer creates ephemeral test
certificates in its temporary directory and deletes them when finished.

## Coverage

- Allocation-free codec: RFC handshake/masking vectors, all Unicode scalar
  values, invalid/incomplete UTF-8, randomized header roundtrips, minimal length
  encoding, 64-bit bounds, control/opcode/RSV restrictions, close codes and
  strict HTTP Upgrade/subprotocol validation.
- Client: short reads/writes, timeout progress and retained fragments, coalesced
  Upgrade+first frame, interleaved controls, outgoing fragmentation/masking,
  malformed frame/UTF-8 rejection, configured limits, transport errors,
  lifecycle cycles and event-view preservation.
- Socket: options, moves, entropy and nonblocking reads; an independent Python
  peer inspects actual TCP wire bytes and computes the accept proof itself.
- Optional native TLS: trusted DNS/IP certificates, untrusted issuer, wrong peer
  identity and handshake timeout. Errors cannot fall back to plaintext.
- Package links, entry points and build dependencies. Separate Project Creator
  tests exercise checkbox/config/settings/export behavior.

See [validation](VALIDATION.md), [API and limits](../docs/websocket.md) and
[examples](../examples/README.md). Host tests and an SDK build
are distinct from physical-device networking, latency or certification results.

## Server and browser tests

The same commands include Server Upgrade, role-specific framing, real listener
lifecycle and an independent browser-style Python client. `--tls` adds strict
WSS identity/trust tests against the server as well as the existing client
TLS tests. The server suite checks Origin/authorization policy, extension offers,
subprotocol choice, coalesced Upgrade/fragments and protocol rejection.

Use `--browser` (or `-Browser` in PowerShell) to run actual Chromium/Chrome/Edge
integration with the shipped browser page. An installed supported browser is
required for this optional suite. It uses a disposable profile and local peers.
See [server validation](SERVER_VALIDATION.md) for exact browser and SDK evidence.

With `--tls --browser` the optional browser suite exercises both WS and WSS.
The WSS browser fixture grants trust only to its temporary certificate's exact
SPKI inside a disposable browser profile. It does not change system trust;
independent Python TLS clients check actual CA/hostname acceptance and rejection
without that exception. Browser children and their profile are owned by the test.

On Windows, make an installed OpenSSL 3 development prefix available to CMake
through `OPENSSL_ROOT_DIR` and put its `bin` directory on the process PATH for
provider DLLs and the certificate fixture command. Then use `-Tls -Browser`.
Project Creator tests can use a short workspace TMP/TEMP directory to avoid
Windows path limits in deep backup fixtures.
