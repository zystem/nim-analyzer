"""Tests of tools/check_hardening.py on small ELF files made here."""
import struct
import unittest

import check_hardening as ch

ET_EXEC, ET_DYN = 2, 3
PF_R, PF_W = 4, 2


def elf(e_type=ET_DYN, interp=True, flags1=0, flags=ch.DF_BIND_NOW, relro=True,
        stack_flags=PF_R | PF_W, dynsym=(), symtab=()):
    """A 64-bit little-endian ELF file with the given program headers and
    symbol tables. A symbol of symtab is a (name, defined) pair."""
    # section data: .dynstr/.dynsym, .strtab/.symtab, the dynamic table, the interpreter
    blobs = []

    def table(names_defined):
        strtab = b"\0"
        syms = b"\0" * 24  # symbol 0 is the null symbol
        for name, defined in names_defined:
            syms += struct.pack("<IBBHQQ", len(strtab), 0x12, 0, 1 if defined else ch.SHN_UNDEF, 0, 0)
            strtab += name.encode() + b"\0"
        return syms, strtab

    dyn = b""
    if flags:
        dyn += struct.pack("<qQ", ch.DT_FLAGS, flags)
    if flags1:
        dyn += struct.pack("<qQ", ch.DT_FLAGS_1, flags1)
    dyn += struct.pack("<qQ", ch.DT_NULL, 0)
    phdrs = []  # (type, flags, data)
    if interp:
        phdrs.append((ch.PT_INTERP, PF_R, b"/lib/ld-linux-x86-64.so.2\0"))
    phdrs.append((ch.PT_DYNAMIC, PF_R | PF_W, dyn))
    if relro:
        phdrs.append((ch.PT_GNU_RELRO, PF_R, b""))
    if stack_flags is not None:
        phdrs.append((ch.PT_GNU_STACK, stack_flags, b""))
    sections = []  # (type, data, link index, entsize)
    sections.append((0, b"", 0, 0))  # section 0 is the null section
    for kind, names in ((ch.SHT_DYNSYM, [(n, True) for n in dynsym]), (ch.SHT_SYMTAB, list(symtab))):
        if names:
            syms, strtab = table(names)
            sections.append((3, strtab, 0, 0))                    # its string table
            sections.append((kind, syms, len(sections) - 1, 24))  # links to the one before
    off = 64 + 56 * len(phdrs)
    body = b""
    ph = b""
    for p_type, p_flags, data in phdrs:
        ph += struct.pack("<IIQQQQQQ", p_type, p_flags, off + len(body), 0, 0, len(data), len(data), 8)
        body += data
    sh = b""
    for sh_type, data, link, entsize in sections:
        sh += struct.pack("<IIQQQQIIQQ", 0, sh_type, 0, 0, off + len(body) if data else 0, len(data), link, 0, 8, entsize)
        body += data
    shoff = off + len(body)
    head = b"\x7fELF" + bytes([2, 1, 1]) + b"\0" * 9
    head += struct.pack("<HHIQQQIHHHHHH", e_type, 62, 1, 0, 64, shoff, 0, 64, 56, len(phdrs), 64, len(sections), 0)
    return head + ph + body + sh


class Pie(unittest.TestCase):
    def test_dynamic_pie(self):
        self.assertTrue(ch.checks(elf())["pie"])

    def test_static_pie(self):
        self.assertTrue(ch.checks(elf(interp=False, flags1=ch.DF_1_PIE))["pie"])

    def test_shared_library_is_not_pie(self):
        # ET_DYN with no interpreter and no DF_1_PIE
        self.assertFalse(ch.checks(elf(interp=False))["pie"])

    def test_fixed_address_is_not_pie(self):
        self.assertFalse(ch.checks(elf(e_type=ET_EXEC))["pie"])
        self.assertFalse(ch.checks(elf(e_type=ET_EXEC, interp=False, flags1=ch.DF_1_PIE))["pie"])


class Canary(unittest.TestCase):
    def test_dynamic_symbol(self):
        self.assertTrue(ch.checks(elf(dynsym=["__stack_chk_fail"]))["canary"])

    def test_dynamic_without_symbol(self):
        self.assertFalse(ch.checks(elf(dynsym=["puts"]))["canary"])

    def test_dynamic_file_does_not_count_the_symbol_table(self):
        # a file with an interpreter must import it; a local copy is not the check
        self.assertFalse(ch.checks(elf(symtab=[("__stack_chk_fail", True)]))["canary"])

    def test_static_defined_in_symbol_table(self):
        f = elf(interp=False, flags1=ch.DF_1_PIE, symtab=[("__stack_chk_fail", True)])
        self.assertTrue(ch.checks(f)["canary"])

    def test_static_undefined_does_not_count(self):
        f = elf(interp=False, flags1=ch.DF_1_PIE, symtab=[("__stack_chk_fail", False)])
        self.assertFalse(ch.checks(f)["canary"])

    def test_static_stripped(self):
        # no symbol table: the check cannot see it, so it fails
        self.assertFalse(ch.checks(elf(interp=False, flags1=ch.DF_1_PIE))["canary"])


class Rest(unittest.TestCase):
    def test_all_pass(self):
        f = elf(interp=False, flags1=ch.DF_1_PIE | ch.DF_1_NOW, flags=0,
                symtab=[("__stack_chk_fail", True)])
        self.assertEqual(ch.checks(f), {"pie": True, "relro": True, "bindnow": True,
                                        "nx-stack": True, "canary": True})

    def test_missing_relro_bindnow_stack(self):
        r = ch.checks(elf(relro=False, flags=0, stack_flags=None))
        self.assertFalse(r["relro"])
        self.assertFalse(r["bindnow"])
        self.assertFalse(r["nx-stack"])

    def test_executable_stack(self):
        self.assertFalse(ch.checks(elf(stack_flags=PF_R | PF_W | ch.PF_X))["nx-stack"])

    def test_not_elf(self):
        with self.assertRaises(ValueError):
            ch.checks(b"#!/bin/sh\n" + b"\0" * 64)


if __name__ == "__main__":
    unittest.main()
