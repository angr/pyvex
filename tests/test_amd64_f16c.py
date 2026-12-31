import unittest

import pyvex


class TestAMD64F16C(unittest.TestCase):
    def test_f16c_conversions(self):
        cases = [
            (b"\xc4\xe2\x79\x13\xc1", "Iop_F16toF32x4"),  # vcvtph2ps xmm0, xmm1
            (b"\xc4\xe2\x7d\x13\xc1", "Iop_F16toF32x8"),  # vcvtph2ps ymm0, xmm1
            (b"\xc4\xe3\x79\x1d\xc1\x00", "Iop_F32toF16x4"),  # vcvtps2ph xmm1, xmm0, 0
            (b"\xc4\xe3\x7d\x1d\xc1\x00", "Iop_F32toF16x8"),  # vcvtps2ph xmm1, ymm0, 0
        ]
        for code, op in cases:
            block = pyvex.lift(code, 0x4000, pyvex.ARCH_AMD64, max_inst=1, opt_level=-1)
            assert block.size == len(code)
            assert block.jumpkind == "Ijk_Boring"
            assert op in block.operations


if __name__ == "__main__":
    unittest.main()
