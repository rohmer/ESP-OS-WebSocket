"""Drive the shipped browser page in a finite, owned headless Chromium profile.

Optional WSS uses an exact ephemeral fixture SPKI trust exception, not a system
CA install. Normal trust/identity rejection is covered by server_peer_test.py.
"""
import argparse
import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import sys
from server_peer_test import certificate, start, stop, finish, masked, exact

class BrowserJob:
    """Windows kill-on-close job: a killed test cannot orphan Chrome children."""
    def __init__(self):
        self.handle=None
        if os.name!='nt':return
        import ctypes
        from ctypes import wintypes
        class Basic(ctypes.Structure):
            _fields_=[('user',ctypes.c_longlong),('kernel',ctypes.c_longlong),('flags',wintypes.DWORD),
                      ('minimum',ctypes.c_size_t),('maximum',ctypes.c_size_t),('active',wintypes.DWORD),
                      ('affinity',ctypes.c_size_t),('priority',wintypes.DWORD),('scheduling',wintypes.DWORD)]
        class Io(ctypes.Structure):
            _fields_=[(name,ctypes.c_ulonglong) for name in ('read','write','other','read_bytes','write_bytes','other_bytes')]
        class Limits(ctypes.Structure):
            _fields_=[('basic',Basic),('io',Io),('process_memory',ctypes.c_size_t),('job_memory',ctypes.c_size_t),
                      ('peak_process',ctypes.c_size_t),('peak_job',ctypes.c_size_t)]
        self.api=ctypes.WinDLL('kernel32',use_last_error=True)
        self.api.CreateJobObjectW.argtypes=[ctypes.c_void_p,wintypes.LPCWSTR];self.api.CreateJobObjectW.restype=wintypes.HANDLE
        self.api.SetInformationJobObject.argtypes=[wintypes.HANDLE,ctypes.c_int,ctypes.c_void_p,wintypes.DWORD]
        self.api.AssignProcessToJobObject.argtypes=[wintypes.HANDLE,wintypes.HANDLE]
        self.api.TerminateJobObject.argtypes=[wintypes.HANDLE,wintypes.UINT]
        self.api.CloseHandle.argtypes=[wintypes.HANDLE]
        self.handle=self.api.CreateJobObjectW(None,None)
        if not self.handle:raise ctypes.WinError(ctypes.get_last_error())
        limits=Limits();limits.basic.flags=0x2000
        if not self.api.SetInformationJobObject(self.handle,9,ctypes.byref(limits),ctypes.sizeof(limits)):
            self.close();raise ctypes.WinError(ctypes.get_last_error())
    def assign(self, process):
        if self.handle:
            import ctypes
            if not self.api.AssignProcessToJobObject(self.handle,int(process._handle)):
                raise ctypes.WinError(ctypes.get_last_error())
    def terminate(self):
        if self.handle:
            import ctypes
            if not self.api.TerminateJobObject(self.handle,1):raise ctypes.WinError(ctypes.get_last_error())
    def close(self):
        if self.handle:
            import ctypes
            handle=self.handle;self.handle=None
            if not self.api.CloseHandle(handle):raise ctypes.WinError(ctypes.get_last_error())

class Cdp:
    def __init__(self, port, path):
        self.socket=socket.create_connection(('127.0.0.1',port),timeout=15)
        self.socket.settimeout(15);self.sequence=0;self.deadline=time.monotonic()+30
        nonce=base64.b64encode(os.urandom(16))
        request=(f'GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ').encode()+nonce+b'\r\n\r\n'
        self.socket.sendall(request);reply=bytearray()
        while not reply.endswith(b'\r\n\r\n'):
            reply.extend(self.read(1,self.deadline));assert len(reply)<4096
        assert reply.startswith(b'HTTP/1.1 101 '),reply
        accept=base64.b64encode(hashlib.sha1(nonce+b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest())
        assert accept in reply,reply
    def read(self,count,deadline):
        data=bytearray()
        while len(data)<count:
            left=deadline-time.monotonic()
            if left<=0:raise TimeoutError('absolute browser DevTools deadline')
            self.socket.settimeout(left)
            part=self.socket.recv(count-len(data))
            if not part:raise EOFError('DevTools closed')
            data.extend(part)
        return bytes(data)
    def call(self, method, params=None, session=None, timeout=15):
        deadline=min(self.deadline,time.monotonic()+timeout)
        self.socket.settimeout(max(.001,deadline-time.monotonic()))
        self.sequence+=1;message={'id':self.sequence,'method':method,'params':params or {}}
        if session:message['sessionId']=session
        self.socket.sendall(masked(1,json.dumps(message,separators=(',',':')).encode()))
        fragments=bytearray()
        while True:
            first,second=self.read(2,deadline);assert not second&128
            length=second&127
            if length==126:length=struct.unpack('!H',self.read(2,deadline))[0]
            elif length==127:length=struct.unpack('!Q',self.read(8,deadline))[0]
            assert length<=4*1024*1024
            body=self.read(length,deadline);opcode=first&15
            if opcode==9:self.socket.sendall(masked(10,body));continue
            if opcode==8:raise EOFError('DevTools closed')
            if opcode==10:continue
            assert opcode in (0,1)
            fragments.extend(body)
            if not first&128:continue
            response=json.loads(fragments);fragments.clear()
            if response.get('id')!=self.sequence:continue
            assert 'error' not in response,response
            return response.get('result',{})
    def close(self):self.socket.close()

def find_browser(explicit):
    if explicit:return Path(explicit)
    candidates=[os.environ.get('WEBSOCKET_TEST_BROWSER'),shutil.which('chromium'),shutil.which('chromium-browser'),
                shutil.which('google-chrome'),shutil.which('msedge'),
                r'C:\Program Files\Google\Chrome\Application\chrome.exe',
                r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe']
    for candidate in candidates:
        if candidate and Path(candidate).is_file():return Path(candidate)
    raise FileNotFoundError('Specify --browser or WEBSOCKET_TEST_BROWSER for a Chromium-family browser')

def fixture_pin(cert):
    tool=shutil.which('openssl') or 'openssl'
    pem=subprocess.run([tool,'x509','-in',str(cert),'-pubkey','-noout'],check=True,capture_output=True,timeout=10).stdout
    der=subprocess.run([tool,'pkey','-pubin','-outform','DER'],input=pem,check=True,capture_output=True,timeout=10).stdout
    return base64.b64encode(hashlib.sha256(der).digest()).decode()

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('executable',type=Path)
    parser.add_argument('--browser');parser.add_argument('--tls',action='store_true');args=parser.parse_args()
    browser=find_browser(args.browser)
    source=Path(__file__).resolve().parents[3]/'examples/websocket/browser'
    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self,*parts,**kwargs):super().__init__(*parts,directory=str(source),**kwargs)
        def log_message(self,*_):pass
    web=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
    http_thread=threading.Thread(target=web.serve_forever,name='owned-browser-http');http_thread.start()
    origin=f'http://127.0.0.1:{web.server_port}'
    server=None;chrome=None;cdp=None
    # Use an ordinary writable build/current directory on Windows: sandbox TEMP
    # can contain punctuation rejected by Chromium's profile path handling.
    directory=Path(tempfile.mkdtemp(prefix='websocket-browser-',dir=Path.cwd())).resolve()
    assert directory.parent==Path.cwd().resolve() and directory.name.startswith('websocket-browser-')
    cert=key=None;job=None
    try:
        extra=[]
        if args.tls:
            cert,key=certificate(directory)
            extra=['--ignore-certificate-errors-spki-list='+fixture_pin(cert)]
        server,port=start(args.executable,'tls-browser' if args.tls else 'browser',cert,key,origin)
        profile=directory/'profile';profile.mkdir()
        log=(directory/'browser.log').open('w',encoding='utf-8')
        command=[str(browser),'--headless=new','--no-first-run','--no-default-browser-check',
                 '--disable-extensions','--disable-background-networking','--disable-sync',
                 '--disable-component-update','--disable-features=MediaRouter',
                 '--remote-debugging-port=0','--user-data-dir='+str(profile.resolve()),*extra,'about:blank']
        if os.name!='nt' and hasattr(os,'geteuid') and os.geteuid()==0:command.insert(1,'--no-sandbox')
        job=BrowserJob()
        chrome=subprocess.Popen(command,stdout=log,stderr=log,creationflags=0x08000000 if os.name=='nt' else 0,
                                start_new_session=os.name!='nt')
        job.assign(chrome)
        active=profile/'DevToolsActivePort';deadline=time.monotonic()+15
        while not active.is_file() and time.monotonic()<deadline:
            if chrome.poll() is not None:
                log.flush()
                raise AssertionError(('browser exited before DevTools startup',chrome.returncode,
                                      (directory/'browser.log').read_text(encoding='utf-8',errors='replace')[-5000:]))
            time.sleep(.05)
        assert active.is_file(),'browser DevTools startup timeout'
        lines=active.read_text().splitlines();cdp=Cdp(int(lines[0]),lines[1])
        target=cdp.call('Target.createTarget',{'url':'about:blank'})['targetId']
        session=cdp.call('Target.attachToTarget',{'targetId':target,'flatten':True})['sessionId']
        cdp.call('Page.enable',session=session)
        cdp.call('Page.navigate',{'url':origin+'/index.html'},session)
        navigation_deadline=time.monotonic()+10
        while True:
            try:
                state=cdp.call('Runtime.evaluate',{'expression':
                    'location.href==='+json.dumps(origin+'/index.html')+"&&document.readyState==='complete'&&!!document.getElementById('connect')",
                    'returnByValue':True},session)
                if state.get('result',{}).get('value') is True:break
            except AssertionError as navigation_error:
                if 'Execution context was destroyed' not in str(navigation_error):raise
            assert time.monotonic()<navigation_deadline,'browser page navigation timeout'
            time.sleep(.02)
        url=f'{"wss" if args.tls else "ws"}://127.0.0.1:{port}/ws'
        expression='''(async()=>{
          const wait=async predicate=>{const end=Date.now()+12000;while(!predicate()){if(Date.now()>end)throw Error('browser fixture timeout');await new Promise(r=>setTimeout(r,20));}};
          await wait(()=>document.getElementById('connect'));
          document.getElementById('url').value=URL_VALUE;
          document.getElementById('connect').click();
          await wait(()=>document.getElementById('status').textContent==='Connected');
          document.getElementById('message').value='browser hello';
          document.getElementById('text').click();document.getElementById('binary').click();
          await wait(()=>document.getElementById('log').textContent.includes('Text: browser hello')&&document.getElementById('log').textContent.includes('Binary: 0, 1, 2, 127, 255'));
          document.getElementById('disconnect').click();
          await wait(()=>document.getElementById('log').textContent.includes('Closed: 1000'));
          return {text:true,binary:true,closed:true,protocol:socket.protocol,origin:location.origin};
        })()'''.replace('URL_VALUE',json.dumps(url))
        result=cdp.call('Runtime.evaluate',{'expression':expression,'awaitPromise':True,'returnByValue':True},session)
        assert 'exceptionDetails' not in result,result
        value=result['result']['value'];assert value=={'text':True,'binary':True,'closed':True,'protocol':'echo','origin':origin},value
        finish(server,'actual-browser-'+('wss' if args.tls else 'ws'))
        print('WEBSOCKET_BROWSER_OK text=1 binary=1 close=1 native_browser_websocket=1 tls='+str(int(args.tls))+
              ' fixture_spki_trust_exception='+str(int(args.tls)))
    finally:
        errors=[]
        if cdp:
            try:cdp.call('Browser.close',timeout=2)
            except (OSError,EOFError,AssertionError,TimeoutError):pass
            finally:cdp.close()
        try:
            if chrome and chrome.poll() is None:
                try:chrome.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    # Kill only the owned process tree. Closing this job also
                    # handles test cancellation/CTest killing the Python owner.
                    if job:job.terminate()
                    try:chrome.kill()
                    except OSError as error:errors.append('Chrome kill: '+repr(error))
                    chrome.wait(timeout=3)
        except Exception as error:errors.append('Chrome shutdown: '+repr(error))
        finally:
            if job:
                try:job.close()
                except Exception as error:errors.append('Chrome job close: '+repr(error))
            if chrome and os.name!='nt':
                import signal
                try:os.killpg(chrome.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                except OSError as error:errors.append('Chrome process-group cleanup: '+repr(error))
        try:
            if server:stop(server)
        except Exception as error:errors.append('Server shutdown: '+repr(error))
        try:
            web.shutdown();web.server_close();http_thread.join(timeout=3)
            if http_thread.is_alive():errors.append('HTTP fixture did not stop')
        except Exception as error:errors.append('HTTP shutdown: '+repr(error))
        if 'log' in locals():log.close()
        # Avoid TemporaryDirectory's Windows permission-retry recursion when a
        # crashed browser/logger briefly retains a file. This checked, owned
        # directory gets one bounded best-effort removal; no broad cleanup.
        cleanup_target=directory.resolve()
        assert cleanup_target==directory and cleanup_target.parent==Path.cwd().resolve() and cleanup_target.name.startswith('websocket-browser-')
        cleaner=threading.Thread(target=lambda:shutil.rmtree(cleanup_target,ignore_errors=True),daemon=True)
        cleaner.start();cleaner.join(timeout=3)
        if directory.exists():print('Browser fixture directory retained: '+str(directory),file=sys.stderr)
        if errors:raise RuntimeError('; '.join(errors))
    print('WEBSOCKET_BROWSER_CLEANUP_OK owned_children_stopped=1')

if __name__=='__main__':main()
