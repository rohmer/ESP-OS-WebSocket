"""Run the shipped native example with its finite owned loopback fixture."""
from pathlib import Path
import subprocess
import sys

firmware = Path(__file__).resolve().parents[3]
server = subprocess.Popen([sys.executable, '-u', str(firmware/'examples/websocket/native/echo_server.py'), '--port', '0'],
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    # select() cannot wait on subprocess pipes on Windows; a reader thread gives
    # startup a finite deadline and is joined after terminating the owned child.
    import queue
    import threading
    ready = queue.Queue()
    reader = threading.Thread(target=lambda: ready.put(server.stdout.readline()))
    reader.start()
    line = ready.get(timeout=10).strip()
    assert line.startswith('Loopback fixture listening on 127.0.0.1:'), line
    port = line.rsplit(':', 1)[1]
    result = subprocess.run([sys.argv[1], '127.0.0.1', port, '/echo', '--plaintext'],
                            text=True, capture_output=True, timeout=15)
    assert result.returncode == 0, (result.stdout, result.stderr)
    output, errors = server.communicate(timeout=5)
    assert server.returncode == 0 and 'WEBSOCKET_ECHO_FIXTURE_OK' in output, (output, errors)
    assert 'WEBSOCKET_EXAMPLE_OK' in result.stdout, result.stdout
    print('WEBSOCKET_EXAMPLE_SMOKE_OK echo=1 close=1 owned_child_stopped=1')
finally:
    if server.poll() is None:
        server.terminate()
        try: server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=3)
    if 'reader' in locals(): reader.join(timeout=3)
