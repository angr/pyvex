"""Tests for constant folding of loads from read-only regions on AMD64.

An AMD64 PE import call (``call qword ptr [rip+disp]``) lifts to a load from a
constant address (the IAT slot). With the slot's section registered as a
read-only region and ``const_prop=True``, the loaded pointer must be recorded
in ``IRSB.const_vals`` so CFG recovery can resolve the call without invoking
an indirect-jump resolver.

Before the fix, pyvex_c/analysis.c read the load address via ``Ico.U32``
(truncating 64-bit addresses) and stored the loaded value in a 4-byte ``UInt``
that ``load_value()`` writes 8 bytes into for I64 loads.
"""

import struct
import unittest

import pyvex

SLOT_ADDR = 0x1_4000_1100  # above 4 GiB so truncated addresses cannot resolve
TARGET = 0x1_40F0_0020


class TestRoRegionConstFoldAmd64(unittest.TestCase):
    """Constant-fold IAT-style loads on AMD64 via registered read-only regions."""

    def _lift_with_region(self, code: bytes) -> pyvex.IRSB:
        region = struct.pack("<Q", TARGET)
        buf = region
        assert pyvex.pvc.register_readonly_region(SLOT_ADDR, len(region), buf)
        try:
            return pyvex.lift(
                code,
                0x1_4000_1000,
                pyvex.ARCH_AMD64,
                load_from_ro_regions=True,
                const_prop=True,
                collect_data_refs=True,
            )
        finally:
            pyvex.pvc.deregister_all_readonly_regions()

    def _assert_next_tmp_folded(self, irsb: pyvex.IRSB):
        assert isinstance(irsb.next, pyvex.expr.RdTmp)
        folded = {cv.tmp: cv.value for cv in irsb.const_vals or []}
        self.assertIn(irsb.next.tmp, folded)
        self.assertEqual(folded[irsb.next.tmp], TARGET)

    def test_call_qword_rip_relative(self):
        # call qword ptr [rip + 0xfa] -> loads SLOT_ADDR
        irsb = self._lift_with_region(b"\xff\x15\xfa\x00\x00\x00")
        self.assertEqual(irsb.jumpkind, "Ijk_Call")
        self._assert_next_tmp_folded(irsb)

    def test_jmp_qword_rip_relative(self):
        # jmp qword ptr [rip + 0xfa] -> loads SLOT_ADDR (IAT jump thunk)
        irsb = self._lift_with_region(b"\xff\x25\xfa\x00\x00\x00")
        self.assertEqual(irsb.jumpkind, "Ijk_Boring")
        self._assert_next_tmp_folded(irsb)

    def test_data_ref_to_slot_is_preserved(self):
        # folding must not drop the xref to the IAT slot itself
        irsb = self._lift_with_region(b"\xff\x15\xfa\x00\x00\x00")
        refs = [(r.data_addr, r.data_size) for r in irsb.data_refs or []]
        self.assertIn((SLOT_ADDR, 8), refs)

    def test_folds_with_many_regions_registered_in_ascending_order(self):
        # Regression: register_readonly_region corrupted the sorted region array when regions were added in
        # ascending start-address order (as iterating a PE's sections does), so a load from a non-last region
        # failed to resolve. Register several regions below the IAT slot's section first, then the real one.
        decoys = [
            (0x1_4000_0000, b"\x00" * 16),
            (0x1_4000_2000, b"\x11" * 16),
            (0x1_4000_3000, b"\x22" * 16),
        ]
        region = struct.pack("<Q", TARGET)
        buf = region
        decoy_bufs = [bytearray(d) for _, d in decoys]
        for (addr, d), db in zip(decoys, decoy_bufs):
            assert pyvex.pvc.register_readonly_region(addr, len(d), db)
        assert pyvex.pvc.register_readonly_region(SLOT_ADDR, len(region), buf)
        # and one above, to exercise the append fast-path after the target region
        tail = bytearray(b"\x33" * 16)
        assert pyvex.pvc.register_readonly_region(0x1_4000_9000, 16, tail)
        try:
            irsb = pyvex.lift(
                b"\xff\x15\xfa\x00\x00\x00",
                0x1_4000_1000,
                pyvex.ARCH_AMD64,
                load_from_ro_regions=True,
                const_prop=True,
                collect_data_refs=True,
            )
            self._assert_next_tmp_folded(irsb)
        finally:
            pyvex.pvc.deregister_all_readonly_regions()

    def test_folds_again_after_a_deregister_and_reregister_cycle(self):
        # Regression: deregister_all_readonly_regions() cleared only the first slot, so the slots after it kept
        # in_use set. The next registration pass then took register_readonly_region's overwrite path without
        # incrementing the region count, and the following region overwrote that slot, silently dropping one.
        decoy_lo = bytearray(b"\x00" * 16)
        decoy_hi = bytearray(b"\x33" * 16)
        region = struct.pack("<Q", TARGET)
        for _ in range(4):
            bufs = [
                (0x1_4000_0000, len(decoy_lo), decoy_lo),
                (SLOT_ADDR, len(region), region),
                (0x1_4000_9000, len(decoy_hi), decoy_hi),
            ]
            for addr, size, buf in bufs:
                assert pyvex.pvc.register_readonly_region(addr, size, buf)
            try:
                irsb = pyvex.lift(
                    b"\xff\x15\xfa\x00\x00\x00",
                    0x1_4000_1000,
                    pyvex.ARCH_AMD64,
                    load_from_ro_regions=True,
                    const_prop=True,
                    collect_data_refs=True,
                )
                self._assert_next_tmp_folded(irsb)
            finally:
                pyvex.pvc.deregister_all_readonly_regions()

    def test_vector_load_keeps_low_quadword(self):
        # vmovdqu ymm0, ymmword ptr [rip + 0xf8]; ret
        region = bytes(range(32))
        assert pyvex.pvc.register_readonly_region(SLOT_ADDR, len(region), region)
        try:
            irsb = pyvex.lift(
                b"\xc5\xfe\x6f\x05\xf8\x00\x00\x00\xc3",
                0x1_4000_1000,
                pyvex.ARCH_AMD64,
                load_from_ro_regions=True,
                const_prop=True,
                collect_data_refs=True,
            )
        finally:
            pyvex.pvc.deregister_all_readonly_regions()
        assert irsb.jumpkind == "Ijk_Ret"
        loads = [
            stmt.tmp
            for stmt in irsb.statements
            if isinstance(stmt, pyvex.stmt.WrTmp) and isinstance(stmt.data, pyvex.expr.Load)
        ]
        folded = {cv.tmp: cv.value for cv in irsb.const_vals or []}
        assert folded[loads[0]] == struct.unpack("<Q", region[:8])[0]

    def test_unregistered_region_does_not_fold(self):
        irsb = pyvex.lift(
            b"\xff\x15\xfa\x00\x00\x00",
            0x1_4000_1000,
            pyvex.ARCH_AMD64,
            load_from_ro_regions=True,
            const_prop=True,
            collect_data_refs=True,
        )
        folded = {cv.tmp: cv.value for cv in irsb.const_vals or []}
        assert isinstance(irsb.next, pyvex.expr.RdTmp)
        self.assertNotIn(irsb.next.tmp, folded)

    def test_load_wrapping_past_top_of_address_space_does_not_fold(self):
        # Regression: load_value() bounds-checked with addr + size, which wraps for a load near 2**64. With a
        # region mapped at 0 the check passed and the load read from before the region's buffer.
        backing = bytearray(b"\xaa" * 8 + b"\x11" * 16)
        buf = pyvex.ffi.from_buffer(backing)
        assert pyvex.pvc.register_readonly_region(0, 16, pyvex.ffi.cast("unsigned char *", buf) + 8)
        try:
            # movabs rax, [0xfffffffffffffffc]
            irsb = pyvex.lift(
                b"\x48\xa1" + struct.pack("<Q", 0xFFFF_FFFF_FFFF_FFFC),
                0x1000,
                pyvex.ARCH_AMD64,
                load_from_ro_regions=True,
                const_prop=True,
            )
        finally:
            pyvex.pvc.deregister_all_readonly_regions()
        self.assertEqual(irsb.const_vals or [], [])


if __name__ == "__main__":
    unittest.main()
