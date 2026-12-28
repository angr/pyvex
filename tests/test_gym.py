# pylint: disable=missing-class-docstring
import unittest

import pyvex


class Tests(unittest.TestCase):
    def test_x86_aam(self):
        irsb = pyvex.lift(b"\xd4\x0b", 0, pyvex.ARCH_X86)
        self.assertEqual(irsb.jumpkind, "Ijk_Boring")
        self.assertEqual(irsb.size, 2)

    def test_x86_aad(self):
        irsb = pyvex.lift(b"\xd5\x0b", 0, pyvex.ARCH_X86)
        self.assertEqual(irsb.jumpkind, "Ijk_Boring")
        self.assertEqual(irsb.size, 2)

    def test_x86_xgetbv(self):
        irsb = pyvex.lift(b"\x0f\x01\xd0", 0, pyvex.ARCH_X86)
        self.assertEqual(irsb.jumpkind, "Ijk_Boring")
        self.assertEqual(irsb.size, 3)

    def test_x86_rdmsr(self):
        irsb = pyvex.lift(b"\x0f\x32", 0, pyvex.ARCH_X86)
        self.assertEqual(irsb.jumpkind, "Ijk_Boring")
        self.assertEqual(irsb.size, 2)

    def test_arm_cps(self):
        for name, instruction in (
            ("cpsid i", b"\x80\x00\x0c\xf1"),
            ("cpsie if", b"\xc0\x00\x08\xf1"),
            ("cps #0x13", b"\x13\x00\x02\xf1"),
        ):
            with self.subTest(name):
                # mrs r3, apsr; <instruction>; orr r2, r7, #4; bx lr
                code = b"\x00\x30\x0f\xe1" + instruction + b"\x04\x20\x87\xe3\x1e\xff\x2f\xe1"
                irsb = pyvex.lift(code, 0x1000, pyvex.ARCH_ARM_LE)
                self.assertEqual(irsb.size, 16)
                self.assertEqual(irsb.jumpkind, "Ijk_Ret")

    def test_arm_setend_is_not_cps(self):
        # setend be
        irsb = pyvex.lift(b"\x00\x02\x01\xf1", 0x1000, pyvex.ARCH_ARM_LE)
        self.assertEqual(irsb.jumpkind, "Ijk_NoDecode")


if __name__ == "__main__":
    unittest.main()
