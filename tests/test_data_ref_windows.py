import unittest

import pyvex
from pyvex.native import pvc

CONST_ADDR = 0x400714
LOAD_ADDR = 0x601001


def _data_refs() -> set[tuple[int, int]]:
    # mov rdi, 0x400714; mov eax, dword ptr [rip + 0x200ff4]; ret
    irsb = pyvex.lift(
        bytes.fromhex("48c7c7140740008b05f40f2000c3"),
        0x400000,
        pyvex.ARCH_AMD64,
        opt_level=1,
        cross_insn_opt=False,
        collect_data_refs=True,
    )
    return {(ref.data_addr, ref.data_size) for ref in irsb.data_refs or []}


class TestDataRefWindows(unittest.TestCase):
    """Data reference windows only filter the data references of an unknown size."""

    def tearDown(self):
        pvc.deregister_all_data_ref_windows()

    def test_no_windows(self):
        assert _data_refs() >= {(CONST_ADDR, 0), (LOAD_ADDR, 4)}

    def test_constant_outside_windows(self):
        assert pvc.register_data_ref_window(0x700000, 0x800000)
        assert _data_refs() == {(LOAD_ADDR, 4)}

    def test_constant_inside_a_window(self):
        # the three windows merge into [0x400000, 0x400715)
        assert pvc.register_data_ref_window(0x400710, 0x400715)
        assert pvc.register_data_ref_window(0x400000, 0x400100)
        assert pvc.register_data_ref_window(0x400100, 0x400710)
        assert not pvc.register_data_ref_window(0x500000, 0x500000)
        assert _data_refs() == {(CONST_ADDR, 0), (LOAD_ADDR, 4)}
        pvc.deregister_all_data_ref_windows()
        assert pvc.register_data_ref_window(0x400000, CONST_ADDR)
        assert _data_refs() == {(LOAD_ADDR, 4)}


if __name__ == "__main__":
    unittest.main()
