"""Validate the shipped WebSocket package and documentation links."""
import json
from pathlib import Path
import re

component = Path(__file__).resolve().parents[1]
firmware = component.parents[1]
spec = json.loads((component / 'SPECIFICATION.json').read_text())
assert spec['vendored_sources'] == []
for name in ('WebSocket.h', 'websocket/Client.h', 'websocket/Codec.h',
             'websocket/SocketTransport.h', 'websocket/Transport.h', 'websocket/Types.h',
             'websocket/Server.h', 'websocket/SocketListener.h'):
    assert (component / 'include' / name).is_file(), name
examples = [path for path in (firmware/'examples/websocket').rglob('README.md')
            if not any(part in ('build', 'managed_components', '__pycache__')
                       for part in path.relative_to(firmware/'examples/websocket').parts)]
docs = [component/'README.md', component/'tests/README.md', component/'tests/VALIDATION.md',
        component/'tests/SERVER_VALIDATION.md', firmware/'docs/websocket.md',
        firmware/'docs/websocket-server.md', *sorted(examples)]
links = 0
for document in docs:
    assert document.is_file(), document
    for target in re.findall(r'\]\(([^)]+)\)', document.read_text(encoding='utf-8')):
        if '://' in target or target.startswith('#'):
            continue
        destination = (document.parent / target.split('#',1)[0]).resolve()
        assert destination.exists(), (document, target)
        links += 1
assert 'REQUIRES grasp' in (component/'CMakeLists.txt').read_text()
assert 'websocket::websocket' in (component/'CMakeLists.txt').read_text()
print(f'WEBSOCKET_PACKAGE_OK headers=8 documents={len(docs)} local_links={links}')
