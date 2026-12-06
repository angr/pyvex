import pyvex

RET = b"\xc3"

X87_INSNS = {
    "fld dword ptr [eax]": b"\xd9\x00",
    "fstp st(1)": b"\xdd\xd9",
    "fabs": b"\xd9\xe1",
    "fucomi st(0), st(1)": b"\xdb\xe9",
    "emms": b"\x0f\x77",
    "paddb mm0, mm1": b"\x0f\xfc\xc1",
    "fninit": b"\xdb\xe3",
    "fnsave [eax]": b"\xdd\x30",
    "frstor [eax]": b"\xdd\x20",
    "fldenv [eax]": b"\xd9\x20",
    "fxrstor [eax]": b"\x0f\xae\x08",
}

OTHER_INSNS = {
    "add eax, ebx": b"\x01\xd8",
    "addsd xmm0, xmm1": b"\xf2\x0f\x58\xc1",
    "fnstenv [eax]": b"\xd9\x30",
    "fxsave [eax]": b"\x0f\xae\x00",
    "ret": b"",
}


def test_uses_x87_stack():
    for arch in (pyvex.ARCH_X86, pyvex.ARCH_AMD64):
        for skip_stmts in (False, True):
            for name, insn in X87_INSNS.items():
                irsb = pyvex.lift(insn + RET, 0x1000, arch, skip_stmts=skip_stmts)
                assert irsb.uses_x87_stack, name
            for name, insn in OTHER_INSNS.items():
                irsb = pyvex.lift(insn + RET, 0x1000, arch, skip_stmts=skip_stmts)
                assert not irsb.uses_x87_stack, name


def test_uses_x87_stack_other_arch():
    # bx lr
    irsb = pyvex.lift(b"\x1e\xff\x2f\xe1", 0x1000, pyvex.ARCH_ARM_LE)
    assert not irsb.uses_x87_stack


def test_uses_x87_stack_extend():
    irsb = pyvex.lift(b"\x01\xd8", 0x1000, pyvex.ARCH_X86)
    assert not irsb.uses_x87_stack
    irsb.extend(pyvex.lift(b"\xd9\x00", 0x1002, pyvex.ARCH_X86))
    assert irsb.uses_x87_stack
    assert irsb.copy().uses_x87_stack
