import getpass
import hashlib
import importlib.resources
import logging
import os
import pickle
import sys
import tempfile
from typing import Any

import cffi

from .vex_ffi import ffi_str as _ffi_str

ffi = cffi.FFI()
log = logging.getLogger(__name__)


def _parse_ffi_str():
    hash_ = hashlib.md5(_ffi_str.encode("utf-8")).hexdigest()
    try:
        uid = os.getuid()
    except AttributeError:
        uid = getpass.getuser()

    cache_location = os.path.join(tempfile.gettempdir(), f"pyvex_ffi_parser_cache.{uid}.{hash_}")

    if os.path.isfile(cache_location):
        # load the cache
        with open(cache_location, "rb") as f:
            stat = os.stat(f.fileno())
            # Windows reports every writable file as group-writable and world-writable
            writable_by_others = sys.platform != "win32" and stat.st_mode & 0o022
            if (isinstance(uid, int) and stat.st_uid != uid) or writable_by_others:
                log.warning("Cannot load cache file; it's owned by another user or world-writable")
                cache = None
            else:
                cache = pickle.loads(f.read())
        if cache is not None:
            ffi._parser._declarations = cache["_declarations"]
            ffi._parser._int_constants = cache["_int_constants"]
            return

    ffi.cdef(_ffi_str)
    # cache the result
    cache = {
        "_declarations": ffi._parser._declarations,
        "_int_constants": ffi._parser._int_constants,
    }
    pickle_output = pickle.dumps(cache)
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(pickle_output)
        try:
            os.rename(f.name, cache_location)
        except OSError:
            # On windows, multiple processes might try to write to the same cache file simultaneously.
            pass


def _find_c_lib():
    # Load the c library for calling into VEX
    if sys.platform in ("win32", "cygwin"):
        library_file = "pyvex.dll"
    elif sys.platform == "darwin":
        library_file = "libpyvex.dylib"
    else:
        library_file = "libpyvex.so"

    pyvex_path = str(importlib.resources.files("pyvex") / "lib" / library_file)
    # parse _ffi_str and use cache if possible
    _parse_ffi_str()
    # RTLD_GLOBAL used for sim_unicorn.so
    lib = ffi.dlopen(pyvex_path)

    if not lib.vex_init():
        raise ImportError("libvex failed to initialize")
    # this looks up all the definitions (wtf)
    dir(lib)
    return lib


pvc: Any = _find_c_lib()  # This should be properly typed, but this seems non trivial
