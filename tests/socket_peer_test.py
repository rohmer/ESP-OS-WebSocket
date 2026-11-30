"""Independent literal RFC 6455 wire peer; owns all listeners and child clients."""
import argparse
import base64
import hashlib
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def exact(connection, size):
    result = bytearray()
    while len(result) < size:
        chunk = connection.recv(size - len(result))
        if not chunk:
            raise AssertionError("client closed before the expected wire bytes")
        result.extend(chunk)
    return bytes(result)


def frame(opcode, payload=b"", fin=True):
    first = (0x80 if fin else 0) | opcode
    if len(payload) < 126:
        return bytes((first, len(payload))) + payload
    if len(payload) < 65536:
        return bytes((first, 126)) + struct.pack("!H", len(payload)) + payload
    return bytes((first, 127)) + struct.pack("!Q", len(payload)) + payload


def read_frame(connection, masks):
    first, second = exact(connection, 2)
    assert first & 0x80 and not first & 0x70, (first, second)
    assert second & 0x80, "client frame must be masked"
    length = second & 127
    if length == 126:
        length = struct.unpack("!H", exact(connection, 2))[0]
        assert length >= 126
    elif length == 127:
        length = struct.unpack("!Q", exact(connection, 8))[0]
        assert length >= 65536
    assert length < 20000
    mask = exact(connection, 4)
    assert mask not in masks, "fresh mask required for each client frame"
    masks.add(mask)
    data = exact(connection, length)
    return first & 15, bytes(value ^ mask[index % 4] for index, value in enumerate(data))


def upgrade(connection, bad=False):
    request = bytearray()
    while not request.endswith(b"\r\n\r\n"):
        request.extend(exact(connection, 1))
        assert len(request) <= 4096
    lines = request.decode("ascii").split("\r\n")
    assert lines[0] == "GET /echo?test=1 HTTP/1.1"
    fields = {}
    for line in lines[1:-2]:
        name, value = line.split(":", 1)
        assert name.lower() not in fields
        fields[name.lower()] = value.strip()
    assert fields["upgrade"].lower() == "websocket"
    assert "upgrade" in [part.strip().lower() for part in fields["connection"].split(",")]
    assert fields["sec-websocket-version"] == "13"
    key = fields["sec-websocket-key"].encode("ascii")
    assert len(base64.b64decode(key, validate=True)) == 16
    assert fields["sec-websocket-protocol"] == "echo"
    accept = base64.b64encode(hashlib.sha1(key + GUID).digest())
    if bad:
        accept = b"incorrect"
    response = (b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\n"
                b"Connection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: " + accept +
                b"\r\nSec-WebSocket-Protocol: echo\r\n\r\n")
    # Force partial HTTP reads as well as partial frame reads.
    for offset in range(0, len(response), 7):
        connection.sendall(response[offset:offset + 7])


def run(executable, mode, certificate=None, key=None, host="127.0.0.1", trusted=True):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(6)
    port = listener.getsockname()[1]
    errors = []
    stopped = threading.Event()

    def peer():
        try:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(6)
                if mode == "tls-timeout":
                    stopped.wait(3)
                    return
                if mode.startswith("tls-"):
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.minimum_version = ssl.TLSVersion.TLSv1_2
                    context.load_cert_chain(certificate, key)
                    try:
                        connection = context.wrap_socket(connection, server_side=True)
                    except ssl.SSLError:
                        if mode == "tls-reject":
                            return
                        raise
                    if mode == "tls-reject":
                        raise AssertionError("invalid trust or hostname was accepted")
                with connection:
                    upgrade(connection, bad=mode == "bad-upgrade")
                    if mode == "bad-upgrade":
                        assert not connection.recv(1)
                        return
                    invalid = {
                        "masked": b"\x81\x81\x00\x00\x00\x00x",
                        "bad-length": b"\x81\x7e\x00\x01x",
                        "invalid-utf8": frame(1, b"\xc0\x80"),
                        "continuation": frame(0, b"x"),
                        "oversize": b"\x82\x7e\x20\x01",
                    }
                    if mode in invalid:
                        connection.sendall(invalid[mode])
                        # A protocol Close may precede EOF; neither is app data.
                        closing = bytearray()
                        try:
                            while chunk := connection.recv(1024):
                                closing.extend(chunk)
                        except ConnectionResetError:
                            # Closing a stream with unread invalid frame bytes
                            # may reset TCP. The CLI checks the protocol result.
                            pass
                        if closing:
                            assert closing[0] == 0x88, "rejected frame produced app data"
                            if len(closing) >= 2:
                                assert closing[1] & 0x80 and (closing[1] & 127) <= 125
                                length = closing[1] & 127
                                if length >= 2 and len(closing) >= length + 6:
                                    mask = closing[2:6]
                                    payload = bytes(value ^ mask[index % 4] for index, value in enumerate(closing[6:6 + length]))
                                    expected = 1007 if mode == "invalid-utf8" else 1009 if mode == "oversize" else 1002
                                    assert struct.unpack("!H", payload[:2])[0] == expected
                        return
                    masks = set()
                    assert read_frame(connection, masks) == (1, b"hello from ESP-OS")
                    expected = bytes((index * 31 + 7) & 255 for index in range(4097))
                    assert read_frame(connection, masks) == (2, expected)
                    assert read_frame(connection, masks) == (9, b"client-probe")
                    wire = (frame(1, b"hi \xce", fin=False) + frame(9, b"probe") +
                            frame(0, b"\xb1") + frame(2, b"\x00\x01\x02") +
                            frame(10, b"client-probe") + frame(8, b"\x03\xe8done"))
                    for offset in range(0, len(wire), 3):
                        connection.sendall(wire[offset:offset + 3])
                    assert read_frame(connection, masks) == (10, b"probe")
                    assert read_frame(connection, masks) == (8, b"\x03\xe8done")
                    assert not connection.recv(1)
        except BaseException as error:
            errors.append(repr(error))
        finally:
            listener.close()

    thread = threading.Thread(target=peer, name="websocket-owned-peer")
    thread.start()
    try:
        result = subprocess.run([str(executable), host, str(port), mode,
                                 str(certificate) if trusted and certificate else "-"],
                                text=True, capture_output=True, timeout=12)
    finally:
        stopped.set()
        thread.join(timeout=7)
        listener.close()
    if thread.is_alive() or errors or result.returncode:
        raise AssertionError((mode, result.returncode, result.stdout, result.stderr, errors, thread.is_alive()))
    print(mode + ": " + result.stdout.strip())


def make_certificate(directory, name, include_ip):
    cert = directory / (name + ".pem")
    key = directory / (name + ".key")
    config = directory / (name + ".cnf")
    config.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")
    san = "DNS:localhost" + (",IP:127.0.0.1" if include_ip else "")
    subprocess.run([shutil.which("openssl") or "openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-nodes", "-config", str(config), "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=" + san], check=True, capture_output=True, timeout=30)
    return cert, key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--tls", action="store_true")
    args = parser.parse_args()
    if args.tls:
        with tempfile.TemporaryDirectory(prefix="websocket-tls-") as temporary:
            directory = Path(temporary)
            cert, key = make_certificate(directory, "with-ip", True)
            run(args.executable, "tls-wire", cert, key, "localhost")
            run(args.executable, "tls-wire", cert, key)
            run(args.executable, "tls-reject", cert, key, trusted=False)
            cert, key = make_certificate(directory, "dns-only", False)
            run(args.executable, "tls-reject", cert, key)
            run(args.executable, "tls-timeout", cert, key)
        count = 5
    else:
        for mode in ("wire", "bad-upgrade", "masked", "bad-length", "invalid-utf8", "continuation", "oversize"):
            run(args.executable, mode)
        count = 7
    print(f"WEBSOCKET_PEER_OK cases={count} owned_peers_joined=1")


if __name__ == "__main__":
    main()
