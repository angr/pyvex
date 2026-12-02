import pyvex

BASE = 0x1000


def _stmts(irsb):
    return [str(s) for s in irsb.statements if not isinstance(s, pyvex.stmt.IMark)]


def _check_same_as_unprefixed(arch, prefix):
    # pushf ; ret
    plain = pyvex.lift(b"\x9c\xc3", BASE + 1, arch)
    junk = pyvex.lift(prefix + b"\x9c\xc3", BASE, arch)
    assert junk.jumpkind == "Ijk_Ret"
    assert junk.size == 3
    assert junk.instruction_addresses == (BASE, BASE + 2)
    assert _stmts(junk) == _stmts(plain)


def test_rep_pushf_x86():
    _check_same_as_unprefixed(pyvex.ARCH_X86, b"\xf3")


def test_repne_pushf_x86():
    _check_same_as_unprefixed(pyvex.ARCH_X86, b"\xf2")


def test_rep_pushf_amd64():
    _check_same_as_unprefixed(pyvex.ARCH_AMD64, b"\xf3")


def test_repne_pushf_amd64():
    _check_same_as_unprefixed(pyvex.ARCH_AMD64, b"\xf2")


def test_rep_pushfw_x86():
    # rep ; data16 pushf
    junk = pyvex.lift(b"\xf3\x66\x9c\xc3", BASE, pyvex.ARCH_X86)
    plain = pyvex.lift(b"\x66\x9c\xc3", BASE + 1, pyvex.ARCH_X86)
    assert junk.jumpkind == "Ijk_Ret"
    assert junk.size == 4
    assert _stmts(junk) == _stmts(plain)


def test_meaningful_rep_prefixes_x86():
    # pause
    assert pyvex.lift(b"\xf3\x90", BASE, pyvex.ARCH_X86).jumpkind == "Ijk_Yield"
    # rep ret
    assert pyvex.lift(b"\xf3\xc3", BASE, pyvex.ARCH_X86).jumpkind == "Ijk_Ret"
    # rep movsb still loops: it exits to itself
    movs = pyvex.lift(b"\xf3\xa4\xc3", BASE, pyvex.ARCH_X86)
    assert movs.size == 2
    assert BASE in movs.constant_jump_targets
