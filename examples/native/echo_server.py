"""Finite single-client loopback echo fixture, not a deployable WebSocket server."""
import argparse
import base64
import hashlib
import socket
import struct


def exact(connection, size):
    data = bytearray()
    while len(data) < size:
        part = connection.recv(size - len(data))
        if not part:
            raise EOFError("client disconnected")
        data.extend(part)
    return bytes(data)


def frame(opcode, data):
    if len(data) < 126:
        return bytes((0x80 | opcode, len(data))) + data
    return bytes((0x80 | opcode, 126)) + struct.pack("!H", len(data)) + data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("port must be 0..65535 (0 selects a free port)")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", args.port))
        listener.listen(1)
        listener.settimeout(60)
        print(f"Loopback fixture listening on 127.0.0.1:{listener.getsockname()[1]}", flush=True)
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(15)
            request = bytearray()
            while not request.endswith(b"\r\n\r\n"):
                request.extend(exact(connection, 1))
                if len(request) > 4096:
                    raise ValueError("oversized upgrade request")
            fields = {}
            for line in request.decode("ascii").split("\r\n")[1:-2]:
                name, value = line.split(":", 1)
                fields[name.lower()] = value.strip()
            nonce = fields["sec-websocket-key"].encode("ascii")
            if len(base64.b64decode(nonce, validate=True)) != 16:
                raise ValueError("invalid nonce")
            accept = base64.b64encode(hashlib.sha1(nonce + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            connection.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                               b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
            for _ in range(32):
                first, second = exact(connection, 2)
                if not first & 0x80 or first & 0x70 or not second & 0x80:
                    raise ValueError("fixture accepts final masked frames only")
                length = second & 127
                if length == 126:
                    length = struct.unpack("!H", exact(connection, 2))[0]
                elif length == 127:
                    raise ValueError("fixture frame limit")
                if length > 16384:
                    raise ValueError("fixture frame limit")
                mask = exact(connection, 4)
                data = bytes(value ^ mask[index % 4] for index, value in enumerate(exact(connection, length)))
                opcode = first & 15
                if opcode in (1, 2):
                    connection.sendall(frame(opcode, data))
                elif opcode == 9:
                    connection.sendall(frame(10, data))
                elif opcode == 8:
                    connection.sendall(frame(8, data))
                    print("WEBSOCKET_ECHO_FIXTURE_OK", flush=True)
                    return
                elif opcode != 10:
                    raise ValueError("unsupported fixture opcode")
            raise ValueError("fixture frame count limit")


if __name__ == "__main__":
    main()
