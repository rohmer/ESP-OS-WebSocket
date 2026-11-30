"""Build and run local WebSocket tests; no dependency downloads."""
import argparse
from pathlib import Path
import subprocess

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', type=Path)
    parser.add_argument('--cmake', default='cmake')
    parser.add_argument('--ctest', default='ctest')
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--sanitizers', action='store_true')
    parser.add_argument('--tls', action='store_true')
    parser.add_argument('--browser', action='store_true')
    args = parser.parse_args()
    if not 1 <= args.jobs <= 64: parser.error('--jobs must be 1..64')
    tests = Path(__file__).resolve().parent
    build = (args.build_dir or tests.parents[2]/'build/websocket-native').resolve()
    build.mkdir(parents=True, exist_ok=True)
    subprocess.run([args.cmake, '-S', str(tests/'native'), '-B', str(build), '-G', 'Ninja',
                    '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_TRY_COMPILE_CONFIGURATION=Release',
                    '-DWEBSOCKET_SANITIZERS='+('ON' if args.sanitizers else 'OFF'),
                    '-DWEBSOCKET_NATIVE_TLS='+('ON' if args.tls else 'OFF'),
                    '-DWEBSOCKET_BROWSER_TESTS='+('ON' if args.browser else 'OFF')], check=True)
    subprocess.run([args.cmake, '--build', str(build), '--parallel', str(args.jobs)], check=True)
    subprocess.run([args.ctest, '--test-dir', str(build), '--output-on-failure',
                    '--output-junit', str(build/'results.xml')], check=True)

if __name__ == '__main__': main()
