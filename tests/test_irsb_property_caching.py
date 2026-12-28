# pylint: disable=missing-class-docstring,no-self-use
import unittest

import pyvex


class TestCacheInvalidationOnExtend(unittest.TestCase):
    def test_cache_invalidation_on_extend(self):
        b = pyvex.block.IRSB(b"\x50", 0, pyvex.ARCH_X86)
        assert b.size == 1
        assert b.instructions == 1
        toappend = pyvex.block.IRSB(b"\x51", 0, pyvex.ARCH_X86)
        toappend.jumpkind = "Ijk_Invalid"
        toappend._direct_next = None  # Invalidate the cache because I manually changed the jumpkind
        assert not toappend.direct_next
        b.extend(toappend)
        assert b.size == 2
        assert b.instructions == 2
        assert not b.direct_next

    def test_instruction_addresses_after_instruction_from_spotter(self):
        nop = b"\x00\x00\xa0\xe1"
        mcr = b"\x10\x0f\x01\xee"  # VEX does not decode this instruction
        bx_lr = b"\x1e\xff\x2f\xe1"
        for code in (nop + mcr + nop + bx_lr, mcr + nop + mcr + bx_lr, mcr + mcr + nop + bx_lr):
            with self.subTest(code.hex()):
                irsb = pyvex.lift(code, 0x1000, pyvex.ARCH_ARM_LE)
                assert irsb.size == 16
                assert irsb.instruction_addresses == (0x1000, 0x1004, 0x1008, 0x100C)
                assert irsb.instructions == 4

    def test_instruction_addresses_after_thumb_instruction_from_spotter(self):
        # nop; cpsid i; nop; bx lr
        irsb = pyvex.lift(b"\x00\xbf\x72\xb6\x00\xbf\x70\x47", 0x1001, pyvex.ARCH_ARM_LE, bytes_offset=1)
        assert irsb.size == 8
        assert irsb.instruction_addresses == (0x1001, 0x1003, 0x1005, 0x1007)
        assert irsb.instructions == 4


if __name__ == "__main__":
    unittest.main()
