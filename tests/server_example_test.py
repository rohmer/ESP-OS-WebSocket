"""Exercise the shipped native server example with ten owned loopback peers."""
import argparse
from pathlib import Path
import queue
import socket
import ssl
import subprocess
import tempfile
import threading
from server_peer_test import ORIGIN, certificate, masked, received, request, stop

def run(executable, identity=None):
    args=[str(executable),'127.0.0.1','0',ORIGIN]
    args+=list(map(str,identity)) if identity else ['--plaintext']
    child=subprocess.Popen(args,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    ready=queue.Queue()
    reader=threading.Thread(target=lambda:ready.put(child.stdout.readline()),name='owned-example-ready')
    reader.start()
    try:
        line=ready.get(timeout=10).strip()
        assert line.startswith('READY '),(line,child.poll())
        port=int(line.split()[1])
        for index in range(10):
            with socket.create_connection(('127.0.0.1',port),timeout=5) as raw:
                raw.settimeout(5)
                connection=raw
                if identity:
                    context=ssl.create_default_context(cafile=str(identity[0]))
                    connection=context.wrap_socket(raw,server_hostname='127.0.0.1')
                with connection:
                    request(connection,'example')
                    text=f'example peer {index}'.encode('ascii')
                    binary=bytes((0,1,index,127,255))
                    connection.sendall(masked(1,text)+masked(2,binary)+masked(9,b'probe'))
                    assert received(connection)==(1,text)
                    assert received(connection)==(2,binary)
                    assert received(connection)==(10,b'probe')
                    connection.sendall(masked(8,b'\x03\xe8done'))
                    assert received(connection)==(8,b'\x03\xe8done')
                    assert not connection.recv(1)
        output,errors=child.communicate(timeout=10)
        assert child.returncode==0 and 'completed=10' in output,(output,errors,child.returncode)
        print(f'WEBSOCKET_SERVER_EXAMPLE_OK peers=10 text=10 binary=10 ping=10 close=10 tls={int(bool(identity))} owned_child_stopped=1')
    finally:
        stop(child)
        reader.join(timeout=3)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('executable',type=Path)
    parser.add_argument('--tls',action='store_true')
    args=parser.parse_args()
    if args.tls:
        with tempfile.TemporaryDirectory(prefix='websocket-server-example-') as directory:
            run(args.executable,certificate(Path(directory)))
    else: run(args.executable)

if __name__=='__main__': main()
