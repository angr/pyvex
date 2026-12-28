import unittest

import pyvex


def lift(data: str, addr: int, arch=pyvex.ARCH_MIPS32_BE, **kwargs) -> pyvex.IRSB:
    return pyvex.lift(bytes.fromhex(data), addr, arch, **kwargs)


# pylint: disable=missing-class-docstring
class TestMipsDelaySlot(unittest.TestCase):
    def test_delay_slot_is_an_instruction(self):
        # b 0x520f28; move $s4, $zero
        irsb = lift("100001aa0000a021", 0x52087C)
        assert irsb.size == 8
        assert irsb.instructions == 2
        assert irsb.instruction_addresses == (0x52087C, 0x520880)
        assert [(s.addr, s.len) for s in irsb.statements if isinstance(s, pyvex.stmt.IMark)] == [
            (0x52087C, 4),
            (0x520880, 4),
        ]

    def test_instruction_count_is_a_valid_limit(self):
        # sltu $v1, $s4, $v0; beql $v1, $zero, 0x43aee0; move $a1, $t0
        for skip_stmts in (False, True):
            irsb = lift("0282182b5060fff70100282d", 0x43AEFC, pyvex.ARCH_MIPS64_BE, skip_stmts=skip_stmts)
            assert irsb.instructions == 3
            again = lift("0282182b5060fff70100282d", 0x43AEFC, pyvex.ARCH_MIPS64_BE, max_inst=irsb.instructions)
            assert (again.size, again.instructions, again.jumpkind) == (irsb.size, 3, "Ijk_Boring")

    def test_exit_of_branch_likely_is_before_the_delay_slot(self):
        irsb = lift("0282182b5060fff70100282d", 0x43AEFC, pyvex.ARCH_MIPS64_BE)
        assert [ins_addr for ins_addr, _, _ in irsb.exit_statements] == [0x43AF00]

    def test_return_address_is_not_a_data_reference(self):
        # bal 0x4000e8; nop
        irsb = lift("0411000100000000", 0x4000E0, collect_data_refs=True)
        assert irsb.jumpkind == "Ijk_Call"
        assert not irsb.data_refs


if __name__ == "__main__":
    unittest.main()
