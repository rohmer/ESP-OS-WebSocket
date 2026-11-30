"""Independent browser-shaped RFC 6455 clients against the actual WS/WSS server."""
import argparse
import base64
import hashlib
from pathlib import Path
import os
import queue
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading

ORIGIN = 'http://127.0.0.1:8000'
GUID = b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

def exact(connection, count):
    data = bytearray()
    while len(data) < count:
        chunk = connection.recv(count-len(data))
        if not chunk: raise EOFError('server closed before expected bytes')
        data.extend(chunk)
    return bytes(data)

def masked(opcode, data=b'', fin=True):
    first = opcode | (128 if fin else 0)
    if len(data) < 126: header = bytes((first,128|len(data)))
    elif len(data) < 65536: header = bytes((first,254)) + struct.pack('!H',len(data))
    else: header = bytes((first,255)) + struct.pack('!Q',len(data))
    key = os.urandom(4)
    return header+key+bytes(value^key[i%4] for i,value in enumerate(data))

def received(connection):
    first,second = exact(connection,2)
    assert first & 128 and not first & 0x70 and not second & 128, (first,second)
    length = second & 127
    if length == 126:
        length = struct.unpack('!H',exact(connection,2))[0];assert length >=126
    elif length == 127:
        length = struct.unpack('!Q',exact(connection,8))[0];assert length >=65536
    assert length <= 8192
    return first & 15, exact(connection,length)

def start(executable, mode, cert=None, key=None, origin=ORIGIN):
    process = subprocess.Popen([str(executable),'0',mode,str(cert or '-'),str(key or '-'),origin],
                               text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    ready = queue.Queue()
    reader = threading.Thread(target=lambda:ready.put(process.stdout.readline()),name='owned-server-ready')
    reader.start()
    try:
        line=ready.get(timeout=12).strip()
        assert line.startswith('READY '),(line,process.poll())
        port=int(line.split()[1]);assert 0<port<65536
        reader.join(timeout=1)
        return process,port
    except BaseException:
        stop(process);reader.join(timeout=3);raise

def stop(process):
    if process.poll() is None:
        process.terminate()
        try: process.wait(timeout=3)
        except subprocess.TimeoutExpired: process.kill();process.wait(timeout=3)

def finish(process, mode):
    output,errors=process.communicate(timeout=12)
    assert process.returncode==0,(mode,process.returncode,output,errors)
    print(mode+': '+output.strip())

def request(connection, mode='wire'):
    nonce=base64.b64encode(os.urandom(16))
    method='POST' if mode=='bad-method' else 'GET'
    origin='https://unlisted.invalid' if mode=='bad-origin' else ORIGIN
    version='12' if mode=='bad-version' else '13'
    target='/wrong' if mode=='bad-target' else '/ws'
    data=(f'{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n'
          f'Connection: keep-alive, Upgrade\r\nOrigin: {origin}\r\nSec-WebSocket-Version: {version}\r\n'
          'Sec-WebSocket-Protocol: unused, echo\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n'
          'Sec-WebSocket-Key: ').encode()+nonce+b'\r\n\r\n'
    # First data frame can be coalesced with Upgrade, as on an eager client.
    if mode=='wire': data+=masked(1,b'hi \xce',False)
    for offset in range(0,len(data),7): connection.sendall(data[offset:offset+7])
    response=bytearray()
    while not response.endswith(b'\r\n\r\n'):
        response.extend(exact(connection,1));assert len(response)<4096
    lines=response.decode('ascii').split('\r\n');fields={}
    for line in lines[1:-2]:
        name,value=line.split(':',1);assert name.lower() not in fields;fields[name.lower()]=value.strip()
    if mode.startswith('bad-'):
        expected={'bad-origin':403,'bad-version':426,'bad-target':404,'bad-method':400}[mode]
        status=int(lines[0].split()[1]);assert status==expected,(mode,status,response)
        if mode=='bad-version':assert fields.get('sec-websocket-version')=='13'
        return
    assert lines[0].startswith('HTTP/1.1 101 '),response
    assert fields.get('upgrade','').lower()=='websocket'
    assert 'upgrade' in [token.strip().lower() for token in fields['connection'].split(',')]
    assert fields['sec-websocket-accept']==base64.b64encode(hashlib.sha1(nonce+GUID).digest()).decode()
    assert fields['sec-websocket-protocol']=='echo'
    assert 'sec-websocket-extensions' not in fields

def run(executable, mode, cert=None,key=None, hostname='localhost',trust=True):
    tls=mode.startswith('tls-');base=mode[4:] if tls else mode
    process,port=start(executable,mode,cert,key)
    try:
        with socket.create_connection(('127.0.0.1',port),timeout=5) as raw:
            raw.settimeout(5)
            if base=='silent-tls':
                # No TLS bytes: finite listener handshake timeout must survive.
                finish(process,mode);return
            connection=raw
            if tls:
                context=ssl.create_default_context(cafile=str(cert) if trust else None)
                try: connection=context.wrap_socket(raw,server_hostname=hostname)
                except ssl.SSLCertVerificationError:
                    assert base=='reject-tls';finish(process,mode);return
                assert base!='reject-tls','untrusted or wrong-host certificate accepted'
            with connection:
                request(connection,base)
                if base.startswith('bad-'):finish(process,mode);return
                bad={
                    'unmasked':b'\x81\x01x',
                    'invalid-utf8':masked(1,b'\xc0\x80'),
                    'continuation':masked(0,b'x'),
                    'oversize':b'\x82\xfe\x10\x01'+os.urandom(4),
                }
                if base in bad:
                    connection.sendall(bad[base])
                    # A failed protocol connection may close immediately. With
                    # unread malicious bytes, Windows commonly sends TCP RST.
                    # If a Close arrives, it must be an unmasked error Close;
                    # the CLI independently requires its protocol-error result.
                    try:
                        opcode,payload=received(connection)
                        assert opcode==8 and struct.unpack('!H',payload[:2])[0] in (1002,1007,1009)
                    except (ConnectionResetError,EOFError):
                        pass
                    finish(process,mode);return
                opcode,payload=received(connection);assert (opcode,payload)==(9,b'server-probe')
                connection.sendall(masked(10,payload))
                connection.sendall(masked(9,b'client-probe')+masked(0,b'\xb1'))
                assert received(connection)==(10,b'client-probe')
                assert received(connection)==(1,b'hi \xce\xb1')
                body=bytes((index*13+5)&255 for index in range(300))
                connection.sendall(masked(2,body))
                assert received(connection)==(2,body)
                connection.sendall(masked(8,b'\x03\xe8done'))
                assert received(connection)==(8,b'\x03\xe8done')
                assert not connection.recv(1)
                finish(process,mode)
    finally: stop(process)

def certificate(directory, ip=True):
    pem=directory/'server.pem';key=directory/'server.key'
    san='DNS:localhost'+(',IP:127.0.0.1' if ip else '')
    config=directory/'fixture-req.cnf'
    config.write_text('[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n'
                      '[dn]\nCN=localhost\n[ext]\nsubjectAltName='+san+'\n'
                      'basicConstraints=critical,CA:TRUE\n'
                      'keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\n'
                      'extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\n',encoding='ascii')
    result=subprocess.run([shutil.which('openssl') or 'openssl','req','-x509','-newkey','rsa:2048','-nodes',
                    '-config',str(config),'-keyout',str(key),'-out',str(pem),'-days','1','-sha256'],
                    capture_output=True,text=True,timeout=30)
    if result.returncode:
        raise RuntimeError('TLS fixture certificate generation failed: '+result.stderr[-2000:])
    return pem,key

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('executable',type=Path);parser.add_argument('--tls',action='store_true');args=parser.parse_args()
    if args.tls:
        with tempfile.TemporaryDirectory(prefix='websocket-server-tls-') as folder:
            cert,key=certificate(Path(folder))
            run(args.executable,'tls-wire',cert,key)
            run(args.executable,'tls-wire',cert,key,hostname='127.0.0.1')
            run(args.executable,'tls-reject-tls',cert,key,trust=False)
            run(args.executable,'tls-reject-tls',cert,key,hostname='wrong.invalid')
            run(args.executable,'tls-silent-tls',cert,key)
        count=5
    else:
        modes=('wire','bad-origin','bad-version','bad-method','bad-target','unmasked','invalid-utf8','continuation','oversize')
        for mode in modes:run(args.executable,mode)
        count=len(modes)
    print(f'WEBSOCKET_SERVER_PEER_OK cases={count} owned_servers_stopped=1')

if __name__=='__main__':main()
