import unittest

import pyvex
from pyvex.native import pvc

XMM0_OFFSET = 224


def _lift(code: str, arch) -> pyvex.IRSB:
    return pyvex.lift(
        bytes.fromhex(code),
        0x1000,
        arch,
        opt_level=1,
        cross_insn_opt=False,
        collect_data_refs=True,
        const_prop=True,
    )


class TestDataRefsNonIntConsts(unittest.TestCase):
    """Floating-point and vector constants are neither data references nor known integer values."""

    def _check_non_int_consts(self, irsb: pyvex.IRSB, const_type: type) -> None:
        stmts = {
            idx
            for idx, stmt in enumerate(irsb.statements)
            if isinstance(stmt, (pyvex.stmt.WrTmp, pyvex.stmt.Put))
            and isinstance(stmt.data, pyvex.expr.Const)
            and isinstance(stmt.data.con, const_type)
        }
        assert stmts

        assert not [ref for ref in irsb.data_refs or [] if ref.stmt_idx in stmts]
        assert not [val for val in irsb.const_vals or [] if val.stmt_idx in stmts]

    def test_arm_vcmpe_zero(self):
        # vcmpe.f32 s2, #0; bx lr
        irsb = _lift("c01ab5ee1eff2fe1", pyvex.ARCH_ARM_LE)
        self._check_non_int_consts(irsb, pyvex.const.F64i)

    def test_x87_fld1(self):
        # fld1; ret
        for arch in (pyvex.ARCH_X86, pyvex.ARCH_AMD64):
            with self.subTest(arch=arch.name):
                irsb = _lift("d9e8c3", arch)
                self._check_non_int_consts(irsb, pyvex.const.F64i)

    def test_amd64_vector_constant(self):
        # pcmpeqd xmm0, xmm0; ret
        irsb = _lift("660f76c0c3", pyvex.ARCH_AMD64)
        self._check_non_int_consts(irsb, pyvex.const.V128)

    def test_vector_constant_invalidates_register_value(self):
        assert pvc.register_initial_register_value(XMM0_OFFSET, 16, 0x1234)
        try:
            # pcmpeqd xmm0, xmm0; movups [rdi], xmm0; ret
            irsb = _lift("660f76c00f1107c3", pyvex.ARCH_AMD64)
        finally:
            pvc.reset_initial_register_values()

        xmm0_tmps = {
            stmt.tmp
            for stmt in irsb.statements
            if isinstance(stmt, pyvex.stmt.WrTmp)
            and isinstance(stmt.data, pyvex.expr.Get)
            and stmt.data.offset == XMM0_OFFSET
        }
        assert xmm0_tmps
        assert not [val for val in irsb.const_vals or [] if val.tmp in xmm0_tmps]

    def test_integer_zero_is_still_collected(self):
        # mov eax, 0; ret
        irsb = _lift("b800000000c3", pyvex.ARCH_AMD64)
        assert any(ref.data_addr == 0 and ref.ins_addr == 0x1000 for ref in irsb.data_refs)


if __name__ == "__main__":
    unittest.main()
