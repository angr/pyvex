"""
Loads ``pvc``, the extension module binding the pyvex C library and libVEX.
"""

import importlib.resources
import os
import sys

if sys.platform == "win32":
    # The extension module links against pyvex.dll. Resolve the file, as lib is split in editable installs
    os.add_dll_directory(os.path.dirname(str(importlib.resources.files("pyvex") / "lib" / "pyvex.dll")))

from . import _pyvex as pvc  # noqa: E402

__all__ = ["pvc"]
