"""Configure-only regression tests for the guarded SDK EMS source integration."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile

BEFORE = '''        ret = handshake->calc_verify(ssl, session_hash, &seed_len);
        if (ret != 0) {
            MBEDTLS_SSL_DEBUG_RET(1, "calc_verify", ret);
        }'''
AFTER = BEFORE.replace('            MBEDTLS_SSL_DEBUG_RET(1, "calc_verify", ret);',
                       '            MBEDTLS_SSL_DEBUG_RET(1, "calc_verify", ret);\n            return ret;')


def case(directory, name, helpers, version=(4, 1, 0), source=BEFORE, expected=True, ambiguous=False):
    folder = directory / name
    library = folder / "provider/library"
    header = folder / "provider/include/mbedtls/build_info.h"
    library.mkdir(parents=True)
    header.parent.mkdir(parents=True)
    header.write_text("\n".join(f"#define MBEDTLS_VERSION_{part} {value}" for part, value in
                               zip(("MAJOR", "MINOR", "PATCH"), version)) + "\n")
    original = library / "ssl_tls.c"
    original.write_text(source + "\n")
    original_hash = hashlib.sha256(original.read_bytes()).hexdigest()
    sources = [original.as_posix()]
    if ambiguous:
        other = folder / "duplicate/ssl_tls.c"
        other.parent.mkdir()
        other.write_text(source + "\n")
        sources.append(other.as_posix())
    lines = ["cmake_minimum_required(VERSION 3.22)", "project(TlsGuard LANGUAGES NONE)",
             "add_library(mbedtls INTERFACE)",
             'set_property(TARGET mbedtls PROPERTY SOURCES "' + '" "'.join(sources) + '")']
    lines.extend('include("' + helper.as_posix() + '")' for helper in helpers)
    lines.extend([
        "get_target_property(verified mbedtls ESPOS_TLS_EMS_VERIFIED)",
        "get_target_property(shared mbedtls ESPOS_TLS_EMS_SOURCE)",
        "if(NOT verified OR NOT EXISTS \"${shared}\")",
        'message(FATAL_ERROR "TLS provider was not verified")', "endif()",
        "get_target_property(sources mbedtls SOURCES)",
        "list(LENGTH sources source_count)",
        "if(NOT source_count EQUAL 1)", 'message(FATAL_ERROR "More than one TLS source selected")', "endif()",
        'file(READ "${shared}" selected)',
        'string(FIND "${selected}" "return ret;" has_return)',
        "if(has_return LESS 0)", 'message(FATAL_ERROR "Selected source lacks error return")', "endif()",
    ])
    for helper in helpers:
        alias = "WEBSOCKET" if helper.name == "TlsIdfHardening.cmake" else "LWM2M"
        lines.extend([f"get_target_property(alias mbedtls ESPOS_{alias}_EMS_SOURCE)",
                      "if(NOT alias STREQUAL shared)",
                      'message(FATAL_ERROR "Protocol uses a different TLS source")', "endif()"])
    (folder / "CMakeLists.txt").write_text("\n".join(lines) + "\n")
    result = subprocess.run([shutil.which("cmake") or "cmake", "-S", str(folder), "-B", str(folder / "build"),
                             "-G", "Ninja"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    if (result.returncode == 0) != expected:
        raise AssertionError((name, result.returncode, result.stdout, result.stderr))
    assert hashlib.sha256(original.read_bytes()).hexdigest() == original_hash, "SDK source was modified"
    print("TLS guard " + name + ": " + ("accepted" if expected else "rejected"))


def main():
    component = Path(__file__).resolve().parents[1]
    websocket = component / "src/TlsIdfHardening.cmake"
    lwm2m = component.parent / "lwm2m/src/DtlsIdfHardening.cmake"
    count = 0
    with tempfile.TemporaryDirectory(prefix="websocket-tls-guard-") as temporary:
        directory = Path(temporary)
        for name, version, source, expected in (
            ("unsafe-4.1.0-backport", (4, 1, 0), BEFORE, True),
            ("already-fixed-4.1.0", (4, 1, 0), AFTER, True),
            ("verified-fixed-4.1.1", (4, 1, 1), AFTER, True),
            ("claimed-fixed-but-unsafe", (4, 1, 1), BEFORE, False),
            ("unsupported-provider-version", (3, 6, 8), AFTER, False),
            ("unknown-4.1.0-layout", (4, 1, 0), "/* unsupported provider layout */", False),
        ):
            case(directory, name, [websocket], version, source, expected)
            count += 1
        case(directory, "ambiguous-source", [websocket], ambiguous=True, expected=False)
        case(directory, "same-helper-twice", [websocket, websocket])
        count += 2
        if lwm2m.is_file():
            case(directory, "websocket-first", [websocket, lwm2m])
            case(directory, "lwm2m-first", [lwm2m, websocket])
            count += 2
    print(f"WEBSOCKET_TLS_GUARD_OK cases={count} external_sdk_unchanged=1")


if __name__ == "__main__":
    main()
