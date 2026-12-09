from __future__ import annotations

import logging
import os
import pickle
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import cffi

from pyvex import native

posix_only = unittest.skipIf(sys.platform == "win32", "requires POSIX file permissions")


class Payload:
    """
    Unpickling a payload creates the marker file.
    """

    def __init__(self, marker: Path):
        self.marker = marker

    def __reduce__(self):
        return open, (str(self.marker), "w")


@unittest.skipIf(sys.platform == "emscripten", "Pyodide has no file permissions")
class TestFFICache(unittest.TestCase):
    def setUp(self):
        self.new_tmp_dir()

    def new_tmp_dir(self) -> None:
        """
        Make `_parse_ffi_str` use an empty temporary directory.
        """
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        self.tmp_dir = root / "tmp"
        self.tmp_dir.mkdir()
        self.marker = root / "marker"
        patcher = mock.patch.object(tempfile, "tempdir", str(self.tmp_dir))
        patcher.start()
        self.addCleanup(patcher.stop)

    def parse(self) -> bool:
        """
        Run `_parse_ffi_str` on a new FFI object.

        :return: True if the declarations were loaded from the cache. False if they were parsed.
        """
        ffi = cffi.FFI()
        with mock.patch.object(native, "ffi", ffi), mock.patch.object(ffi, "cdef", wraps=ffi.cdef) as cdef:
            native._parse_ffi_str()
        assert "typedef VexArch" in ffi._parser._declarations
        return not cdef.called

    @property
    def cache(self) -> Path:
        (cache,) = self.tmp_dir.iterdir()
        return cache

    def plant_payload(self) -> None:
        self.cache.write_bytes(pickle.dumps(Payload(self.marker)))

    def assert_rejected(self) -> None:
        with self.assertLogs(native.log, logging.WARNING) as logs:
            assert not self.parse()
        assert "Cannot load cache file" in logs.output[0]
        assert not self.marker.exists()

    def test_cache_is_reused(self):
        with self.assertNoLogs(native.log, logging.WARNING):
            assert not self.parse()
            assert self.cache.is_file()
            assert self.parse()

    @posix_only
    def test_created_cache_is_only_writable_by_owner(self):
        old_umask = os.umask(0o022)
        try:
            assert not self.parse()
        finally:
            os.umask(old_umask)

        st = self.cache.stat()
        assert st.st_uid == os.getuid()
        assert st.st_mode & 0o022 == 0

    @posix_only
    def test_writable_by_others_cache_is_rejected(self):
        for mode in (0o620, 0o602, 0o666):
            with self.subTest(mode=oct(mode)):
                self.new_tmp_dir()
                assert not self.parse()
                self.plant_payload()
                self.cache.chmod(mode)

                self.assert_rejected()

    @posix_only
    def test_cache_of_another_user_is_rejected(self):
        # the cache is named after the fake uid and owned by the real uid
        with mock.patch.object(os, "getuid", return_value=os.getuid() + 1):
            assert not self.parse()
            self.plant_payload()

            self.assert_rejected()


if __name__ == "__main__":
    unittest.main()
