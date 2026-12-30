# sbx audio shim for the Python voice stack, staged on PYTHONPATH under `audio = true`.
#
# It patches two ecosystem quirks a hermetic, MITM-proxied cage exposes. Both are additive/conditional
# and generic (any ctypes / any certifi consumer benefits), and it is embedded verbatim into the sbx
# binary (`include_str!`) — no interpolation, so it is safe to stage as-is.
#
# Python imports only the first `sitecustomize` on sys.path, which is this one: it runs the next one
# itself, the one Python would have imported without it. Each Python of nixpkgs ships one, which
# makes the packages of a `withPackages` environment visible to that environment's commands.

import os
import glob
import sys

try:
    import ctypes.util
except ImportError:
    # A Python built without libffi has no ctypes, and so no lookup to extend.
    ctypes = None

# (1) Resolve native libraries from LD_LIBRARY_PATH.
# A hermetic cage has no ldconfig/gcc/ld, so the stock ctypes.util.find_library (which shells out to
# one of those) returns None — breaking any package that loads a native library by name, notably
# sounddevice, which resolves PortAudio via find_library("portaudio"). Scan LD_LIBRARY_PATH as a last
# resort; the returned full path is then dlopen'ed directly. Additive: the stock lookup wins when it
# succeeds.
_sbx_orig_find_library = ctypes.util.find_library if ctypes else None


def _sbx_version(path):
    # What follows `.so` as numbers, so that `.so.10` comes after `.so.9`.
    numbers = os.path.basename(path).rpartition(".so")[2].split(".")
    return [int(number) if number.isdigit() else -1 for number in numbers]


def _sbx_find_library(name):
    found = _sbx_orig_find_library(name)
    if found:
        return found
    for directory in os.environ.get("LD_LIBRARY_PATH", "").split(os.pathsep):
        if not directory:
            continue
        for pattern in ("lib%s.so.*" % name, "lib%s.so" % name, "%s.so.*" % name, "%s.so" % name):
            # The directory is a path, not a pattern: `glob.escape` keeps a `[` or a `*` in it literal.
            hits = glob.glob(os.path.join(glob.escape(directory), pattern))
            if hits:
                return max(hits, key=_sbx_version)
    return found


if ctypes:
    ctypes.util.find_library = _sbx_find_library


def _sbx_run_next():
    # Run the `sitecustomize` that follows this directory on sys.path, in this one's place.
    try:
        from importlib.machinery import PathFinder
        from importlib.util import module_from_spec
    except ImportError:
        return
    here = os.path.dirname(os.path.abspath(__file__))
    entries = [os.path.abspath(entry) for entry in sys.path]
    if here not in entries:
        return
    spec = PathFinder.find_spec("sitecustomize", sys.path[entries.index(here) + 1 :])
    if spec is None or spec.loader is None:
        return
    module = module_from_spec(spec)
    sys.modules["sitecustomize"] = module
    spec.loader.exec_module(module)


# (2) Make certifi honor SSL_CERT_FILE.
# A certifi-pinned TLS client (edge-tts's read-aloud) verifies against certifi's Mozilla bundle
# (ssl.create_default_context(cafile=certifi.where())) and ignores SSL_CERT_FILE. Under the egress
# allowlist the cage's only egress is sbx's TLS-terminating proxy with a per-session MITM CA, which
# certifi does not know -> CERTIFICATE_VERIFY_FAILED and read-aloud fails. sbx already sets
# SSL_CERT_FILE to that CA (the same one curl/requests/nix trust); make certifi.where() return it so a
# certifi-pinned tool trusts the same CA as every other client. Only when SSL_CERT_FILE is set (i.e.
# under the MITM proxy); left alone otherwise, so direct TLS keeps the real Mozilla roots.
# Best-effort: no certifi installed -> no-op.
def _sbx_trust_the_proxy():
    ca = os.environ.get("SSL_CERT_FILE")
    if not (ca and os.path.exists(ca)):
        return
    try:
        import certifi

        certifi.where = lambda: ca
        import certifi.core

        certifi.core.where = lambda: ca
    except Exception:
        pass


# The next one first: it may put on sys.path the directory certifi is in. An error of its own is
# left to Python, which reports it as it does without this file.
try:
    _sbx_run_next()
finally:
    _sbx_trust_the_proxy()
