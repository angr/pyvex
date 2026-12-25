import pyvex

BASE = 0x401000
OFF_EAX = 8
OFF_ECX = 12
OFF_EBX = 20
OFF_ESI = 32
OFF_EDI = 36
OFF_FS = 294


def _get_reads(irsb):
    reads = []
    for stmt in irsb.statements:
        for expr in stmt.expressions:
            if isinstance(expr, pyvex.expr.Get):
                reads.append((expr.offset, expr.ty))
    return reads


def _put_writes(irsb, state_env):
    writes = []
    for stmt in irsb.statements:
        if isinstance(stmt, pyvex.stmt.Put):
            writes.append((stmt.offset, stmt.data.result_type(state_env)))
    return writes


def test_x86_addr16_modrm_moffs_and_lea16():
    # mov ebx, dword ptr fs:[0x0030]
    irsb_modrm = pyvex.lift(b"\x64\x67\x8b\x1e\x30\x00", BASE, pyvex.ARCH_X86, max_inst=1)
    assert irsb_modrm.jumpkind == "Ijk_Boring"
    assert irsb_modrm.size == 6
    assert (OFF_FS, "Ity_I16") in _get_reads(irsb_modrm)

    # mov eax, dword ptr fs:[0x0030] (16-bit moffs16)
    irsb_moffs = pyvex.lift(b"\x64\x67\xa1\x30\x00", BASE, pyvex.ARCH_X86, max_inst=1)
    assert irsb_moffs.jumpkind == "Ijk_Boring"
    assert irsb_moffs.size == 5
    assert (OFF_FS, "Ity_I16") in _get_reads(irsb_moffs)

    # lea ax, [bx + di + 0x1234] (0x66 + 0x67)
    irsb_lea = pyvex.lift(b"\x66\x67\x8d\x81\x34\x12", BASE, pyvex.ARCH_X86, max_inst=1)
    assert irsb_lea.jumpkind == "Ijk_Boring"
    assert irsb_lea.size == 6
    reads = _get_reads(irsb_lea)
    assert (OFF_EBX, "Ity_I16") in reads
    assert (OFF_EDI, "Ity_I16") in reads
    assert (OFF_EAX, "Ity_I16") in _put_writes(irsb_lea, irsb_lea.tyenv)


def test_x86_post_rep_addr16_and_seg_string_ops():
    # Canonical prefix order: Group 1 (F3/F2) before Group 4 (67)
    # rep stosb es:[di], al
    stos = pyvex.lift(b"\xf3\x67\xaa", BASE, pyvex.ARCH_X86, max_inst=1)
    assert stos.jumpkind == "Ijk_Boring"
    assert stos.size == 3
    assert BASE in stos.constant_jump_targets
    stos_reads = _get_reads(stos)
    stos_writes = _put_writes(stos, stos.tyenv)
    assert (OFF_ECX, "Ity_I16") in stos_reads
    assert (OFF_EDI, "Ity_I16") in stos_reads
    assert (OFF_ECX, "Ity_I16") in stos_writes
    assert (OFF_EDI, "Ity_I16") in stos_writes
    assert (OFF_ECX, "Ity_I32") not in stos_writes
    assert (OFF_EDI, "Ity_I32") not in stos_writes

    # repne scasb al, es:[di]
    scas = pyvex.lift(b"\xf2\x67\xae", BASE, pyvex.ARCH_X86, max_inst=1)
    assert scas.jumpkind == "Ijk_Boring"
    assert scas.size == 3
    assert (OFF_ECX, "Ity_I16") in _get_reads(scas)
    assert (OFF_EDI, "Ity_I16") in _get_reads(scas)

    # tzcnt eax, dword ptr [bx] (F3 67 0F BC 07)
    tzcnt = pyvex.lift(b"\xf3\x67\x0f\xbc\x07", BASE, pyvex.ARCH_X86, max_inst=1)
    assert tzcnt.jumpkind == "Ijk_Boring"
    assert tzcnt.size == 5
    assert (OFF_EBX, "Ity_I16") in _get_reads(tzcnt)

    # lods dword ptr fs:[si] (64 67 AD) and rep movsd es:[di], fs:[si] (F3 64 67 A5)
    lods_fs = pyvex.lift(b"\x64\x67\xad", BASE, pyvex.ARCH_X86, max_inst=1)
    assert lods_fs.jumpkind == "Ijk_Boring"
    assert lods_fs.size == 3
    assert (OFF_FS, "Ity_I16") in _get_reads(lods_fs)
    assert (OFF_ESI, "Ity_I16") in _get_reads(lods_fs)
    assert (OFF_ESI, "Ity_I16") in _put_writes(lods_fs, lods_fs.tyenv)

    movs_fs = pyvex.lift(b"\xf3\x64\x67\xa5", BASE, pyvex.ARCH_X86, max_inst=1)
    assert movs_fs.jumpkind == "Ijk_Boring"
    assert movs_fs.size == 4
    assert (OFF_FS, "Ity_I16") in _get_reads(movs_fs)
    assert (OFF_ECX, "Ity_I16") in _put_writes(movs_fs, movs_fs.tyenv)
    assert (OFF_ESI, "Ity_I16") in _put_writes(movs_fs, movs_fs.tyenv)
    assert (OFF_EDI, "Ity_I16") in _put_writes(movs_fs, movs_fs.tyenv)


def test_x86_addr16_jcxz_loop_and_xlat():
    # jcxz +4 (67 E3 04) must test CX, not ECX
    jcxz = pyvex.lift(b"\x67\xe3\x04\x90", BASE, pyvex.ARCH_X86, max_inst=1)
    assert jcxz.jumpkind == "Ijk_Boring"
    assert jcxz.size == 3
    assert (BASE + 7) in jcxz.constant_jump_targets
    assert (OFF_ECX, "Ity_I16") in _get_reads(jcxz)
    assert (OFF_ECX, "Ity_I32") not in _get_reads(jcxz)

    # loop -2 (67 E2 FE) must decrement and test CX, preserving upper 16 bits of ECX
    loop16 = pyvex.lift(b"\x67\xe2\xfe\x90", BASE, pyvex.ARCH_X86, max_inst=1)
    assert loop16.jumpkind == "Ijk_Boring"
    assert loop16.size == 3
    assert (BASE + 1) in loop16.constant_jump_targets
    assert (OFF_ECX, "Ity_I16") in _put_writes(loop16, loop16.tyenv)
    assert (OFF_ECX, "Ity_I32") not in _put_writes(loop16, loop16.tyenv)

    # xlat byte ptr fs:[bx] (64 67 D7) and 66 67 D7
    xlat16 = pyvex.lift(b"\x64\x67\xd7", BASE, pyvex.ARCH_X86, max_inst=1)
    assert xlat16.jumpkind == "Ijk_Boring"
    assert xlat16.size == 3
    assert (OFF_FS, "Ity_I16") in _get_reads(xlat16)
    assert (OFF_EBX, "Ity_I16") in _get_reads(xlat16)
    assert (OFF_EBX, "Ity_I32") not in _get_reads(xlat16)

    xlat_66_67 = pyvex.lift(b"\x66\x67\xd7", BASE, pyvex.ARCH_X86, max_inst=1)
    assert xlat_66_67.jumpkind == "Ijk_Boring"
    assert xlat_66_67.size == 3
