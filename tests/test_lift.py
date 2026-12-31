import array
import ctypes
import unittest

import pyvex
from pyvex import IRSB, lift
from pyvex.errors import PyVEXError
from pyvex.lifting.util import GymratLifter, Instruction, JumpKind


# pylint: disable=R0201
# pylint: disable=C0115
class TestLift(unittest.TestCase):
    def test_partial_lift(self):
        """This tests that gymrat correctly handles the case where an
        instruction is longer than the remaining input.
        """

        class NOP(Instruction):
            name = "nop"
            bin_format = "0000111100001111"

            def compute_result(self, *args):
                pass

        class NOPLifter(GymratLifter):
            instrs = [NOP]

        lifter = NOPLifter(pyvex.ARCH_AMD64, 0)
        # this should not throw an exception
        block = lifter.lift("\x0f\x0fa")
        assert block.size == 2
        assert block.instructions == 1
        assert block.jumpkind == JumpKind.NoDecode

    def test_decode_error_reaches_the_caller_as_itself(self):
        """This tests that a failure before the first instruction is decoded reaches
        the caller as itself, rather than as an UnboundLocalError raised by the
        handler that reports it.
        """

        class CreateBitstrmError(Exception):
            pass

        class BrokenLifter(GymratLifter):
            instrs = []

            def create_bitstrm(self):
                raise CreateBitstrmError("no stream")

        lifter = BrokenLifter(pyvex.ARCH_AMD64, 0)
        with self.assertRaises(CreateBitstrmError):
            lifter.lift(b"\x90")

    def test_skipstmts_toomanyexits(self):
        # https://github.com/angr/pyvex/issues/153

        old_exit_limit = IRSB.MAX_EXITS
        IRSB.MAX_EXITS = 32

        bytes_ = bytes.fromhex(
            "0DF1B00B2EAB94E8030008938BE803000DF1C0089AE8030083E"
            "80300019B0DF1F00A339AE669E26193E8030085E8030098E803"
            "0083E80300069B95E8030088E80300A26993E803004A9200236"
            "3622362A361E362A36238AC029A069484E8030012AC09982993"
            "28932B9303C885E8030092E8030084E803009AE8030082E8030"
            "02A460A9D26993E910B9941910D9942910C992A93409548AD43"
            "9194E803008AE8030027983F9927913F909BE803000DF5887B2"
            "69335938BE803000DF58C7B089903C98BE8030098E8030084E8"
            "030095E8030088E803004B993391329394E8030034933793369"
            "3069C059B4C93049B4E9350ABCDF834C1CDF83CE185E8030094"
            "E803004B9683E8030015A94498C4F7E2EA "
        )
        arch = pyvex.ARCH_ARM_LE
        # Lifting the first four bytes will not cause any problem. Statements should be skipped as expected
        b = IRSB(bytes_[:34], 0xC6951, arch, opt_level=1, bytes_offset=5, skip_stmts=True)
        assert len(b.exit_statements) > 0
        assert not b.has_statements

        # Lifting the entire block will cause the number of exit statements go
        # beyond the limit (currently 32). PyVEX will
        # automatically relift this block without skipping the statements
        b = IRSB(bytes_, 0xC6951, arch, opt_level=1, bytes_offset=5, skip_stmts=True)
        assert b.statements is not None
        assert len(b.exit_statements) > 32

        # Restore the setting
        IRSB.MAX_EXITS = old_exit_limit

    def test_max_bytes(self):
        data = bytes.fromhex("909090909090c3")
        arch = pyvex.ARCH_X86
        assert lift(data, 0x1000, arch, max_bytes=None).size == len(data)
        assert lift(data, 0x1000, arch, max_bytes=len(data) - 1).size == len(data) - 1
        assert lift(data, 0x1000, arch, max_bytes=len(data) + 1).size == len(data)

        for data2 in (bytearray(data), memoryview(data), array.array("B", data), (ctypes.c_char * len(data))(*data)):
            assert lift(data2, 0x1000, arch).size == len(data)
            assert lift(data2, 0x1000, arch, max_bytes=len(data)).size == len(data)
            assert lift(data2, 0x1000, arch, max_bytes=len(data) - 1).size == len(data) - 1
        self.assertRaises(TypeError, lift, object(), 0x1000, arch)

    def test_max_bytes_with_bytes_offset(self):
        # https://github.com/angr/pyvex/issues/482
        # Lifting must stop at the end of data, not bytes_offset bytes past it.
        prefix = bytes.fromhex("31c0e8a932f9ff")
        data = prefix + bytes.fromhex("c7442408b55f5999896c2404")  # mov dword ptr [rsp+8], imm32; mov [rsp+4], ebp
        arch = pyvex.ARCH_AMD64
        addr = 0x1000 + len(prefix)
        for buf in (data, bytearray(data), memoryview(data)):
            irsb = lift(buf, addr, arch, bytes_offset=len(prefix))
            assert irsb.size == len(data) - len(prefix)
            assert irsb.instructions == 2
            irsb = lift(buf, addr, arch, max_bytes=len(data), bytes_offset=len(prefix))
            assert irsb.size == len(data) - len(prefix)
            assert irsb.instructions == 2

        self.assertRaises(PyVEXError, lift, data, 0x1000 + len(data), arch, bytes_offset=len(data))

        # For THUMB, both addr and bytes_offset carry the THUMB bit
        data = bytes.fromhex("aaaa00bf00bf")  # junk, nop, nop
        irsb = lift(data, 0x1003, pyvex.ARCH_ARM_LE, bytes_offset=3)
        assert irsb.size == 4
        assert irsb.instructions == 2

    def test_lift_window_overread_deterministic(self):
        """libVEX decoders may read the full length of an instruction that
        starts inside the lift window, i.e. a few bytes past ``max_bytes`` --
        and past the end of the buffer when the window ends at it. Zero-copy
        (bytearray/memoryview) inputs must be padded the same way bytes inputs
        are, so the result does not depend on whatever happens to follow the
        buffer in memory.
        """
        arch = pyvex.ARCH_S390X
        # s390x code ending with the first 4 bytes of a 6-byte `lg`; a 0x04
        # byte past the window would complete it into a valid instruction,
        # flipping the block from Ijk_NoDecode to Ijk_Boring.
        window = bytes.fromhex("070707070707eb6ff0300024b904001fa7fbff60e310f0000024c0c000000a060707e340f110")
        backing = bytearray(window + b"\x04" * 8)
        mv = memoryview(backing)[: len(window)]
        ref = lift(window, 0x400B5A, arch, opt_level=1)
        assert ref.jumpkind == "Ijk_NoDecode"
        for data in (bytearray(window), mv):
            irsb = lift(data, 0x400B5A, arch, opt_level=1)
            assert irsb.jumpkind == ref.jumpkind
            assert str(irsb) == str(ref)

    def test_lift_continues_after_nodecode_with_buffers(self):
        # libVEX does not decode swapgs, so the lift continues after the first two nops
        code = b"\x90\x90\x0f\x01\xf8\x90\xc3"
        expected = lift(code, 0x1000, pyvex.ARCH_AMD64)
        assert expected.size == len(code)
        assert expected.instructions == 5
        assert expected.jumpkind == "Ijk_Ret"
        for data in (bytearray(code), memoryview(code), array.array("B", code)):
            block = lift(data, 0x1000, pyvex.ARCH_AMD64)
            assert str(block) == str(expected)

        # The items of this memoryview are four bytes wide
        wide = memoryview(code + b"\xcc").cast("I")
        block = lift(wide, 0x1000, pyvex.ARCH_AMD64, max_bytes=len(code))
        assert str(block) == str(expected)

        padded = b"\xcc" * 3 + code + b"\xcc" * 16
        block = lift(padded, 0x1000, pyvex.ARCH_AMD64, max_bytes=len(code), bytes_offset=3)
        assert str(block) == str(expected)

    def test_skipstmts_division_exits(self):
        cases = [
            # idiv ecx; test eax, eax; jne 0x100b
            (pyvex.ARCH_AMD64, bytes.fromhex("f7f985c07505"), 0x1000, 0),
            # sdiv r0, r0, r1; cbz r0, 0x1008; bx lr
            (pyvex.ARCH_ARM_LE, bytes.fromhex("90fbf1f000b17047"), 0x1001, 1),
        ]
        for arch, data, addr, bytes_offset in cases:
            full = lift(data, addr, arch, bytes_offset=bytes_offset, opt_level=1)
            skip = lift(data, addr, arch, bytes_offset=bytes_offset, opt_level=1, skip_stmts=True)
            assert not skip.has_statements
            full_exits = [(a, i, s.jumpkind, s.dst.value) for a, i, s in full.exit_statements]
            skip_exits = [(a, i, s.jumpkind, s.dst.value) for a, i, s in skip.exit_statements]
            assert full_exits[0][2] == "Ijk_SigFPE_IntDiv"
            assert skip_exits == full_exits


if __name__ == "__main__":
    unittest.main()
