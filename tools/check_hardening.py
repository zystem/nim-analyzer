"""Check the hardening of an ELF binary: usage check_hardening.py FILE JUNIT.

Reads the ELF file itself (64-bit, little-endian) and checks:
  pie       the file type is ET_DYN with an interpreter, or ET_DYN with
            DF_1_PIE in DT_FLAGS_1 (a static PIE: no interpreter); a shared
            library is ET_DYN with neither
  relro     a PT_GNU_RELRO segment exists
  bindnow   DT_FLAGS has DF_BIND_NOW or DT_FLAGS_1 has DF_1_NOW (full RELRO)
  nx-stack  PT_GNU_STACK exists and is not executable
  canary    the dynamic symbols name __stack_chk_fail (stack protector); in a
            file with no interpreter (static) the symbol table defines it,
            which the linker does only when compiled code calls it

Writes one JUnit test case per check to JUNIT; exit 0 when all pass, 1 when
one fails, 2 on a usage error or a file that is not a 64-bit ELF.
"""
import os
import struct
import sys
import xml.etree.ElementTree as ET

PT_INTERP, PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO = 3, 2, 0x6474E551, 0x6474E552
PF_X = 1
DT_NULL, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_FLAGS, DT_FLAGS_1 = 0, 5, 6, 10, 30, 0x6FFFFFFB
DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 0x8, 0x1, 0x08000000
SHT_SYMTAB, SHT_DYNSYM = 2, 11
SHN_UNDEF = 0


def parse(data):
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("not a 64-bit little-endian ELF file")
    e_type, = struct.unpack_from("<H", data, 16)
    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 54)
    phdrs = []
    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(
            "<IIQQQQ", data, e_phoff + i * e_phentsize)
        phdrs.append((p_type, p_flags, p_offset, p_vaddr, p_filesz))
    shdrs = []
    for i in range(e_shnum):
        _, sh_type, _, _, sh_offset, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        shdrs.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
    return e_type, phdrs, shdrs


def dynamic_flags(data, phdrs):
    flags = flags1 = 0
    for p_type, _, off, _, size in phdrs:
        if p_type != PT_DYNAMIC:
            continue
        for pos in range(off, off + size, 16):
            tag, val = struct.unpack_from("<qQ", data, pos)
            if tag == DT_NULL:
                break
            if tag == DT_FLAGS:
                flags = val
            elif tag == DT_FLAGS_1:
                flags1 = val
    return flags, flags1


def symbols(data, shdrs, kind, defined_only=False):
    """The names in the symbol tables of section type `kind`; with
    defined_only, only the symbols defined in the file."""
    names = set()
    for sh_type, off, size, link, entsize in shdrs:
        if sh_type != kind or entsize == 0:
            continue
        str_off = shdrs[link][1]
        for pos in range(off, off + size, entsize):
            st_name, = struct.unpack_from("<I", data, pos)
            st_shndx, = struct.unpack_from("<H", data, pos + 6)
            if defined_only and st_shndx == SHN_UNDEF:
                continue
            end = data.index(b"\0", str_off + st_name)
            names.add(data[str_off + st_name:end].decode("ascii", "replace"))
    return names


def dynamic_symbols(data, shdrs):
    return symbols(data, shdrs, SHT_DYNSYM)


def checks(data):
    e_type, phdrs, shdrs = parse(data)
    types = {p[0] for p in phdrs}
    flags, flags1 = dynamic_flags(data, phdrs)
    stack = [p for p in phdrs if p[0] == PT_GNU_STACK]
    static = PT_INTERP not in types
    canary = "__stack_chk_fail" in dynamic_symbols(data, shdrs)
    if static and not canary:
        canary = "__stack_chk_fail" in symbols(data, shdrs, SHT_SYMTAB, defined_only=True)
    return {
        "pie": e_type == 3 and (not static or bool(flags1 & DF_1_PIE)),
        "relro": PT_GNU_RELRO in types,
        "bindnow": bool(flags & DF_BIND_NOW or flags1 & DF_1_NOW),
        "nx-stack": bool(stack) and not stack[0][1] & PF_X,
        "canary": canary,
    }


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        with open(argv[1], "rb") as f:
            result = checks(f.read())
    except (OSError, ValueError, struct.error) as e:
        print(f"check_hardening: {argv[1]}: {e}", file=sys.stderr)
        return 2
    failed = [k for k, ok in result.items() if not ok]
    suite = ET.Element("testsuite", name="hardening", tests=str(len(result)),
                       failures=str(len(failed)), errors="0")
    for name, ok in result.items():
        case = ET.SubElement(suite, "testcase", classname="hardening", name=name)
        if not ok:
            ET.SubElement(case, "failure", message=f"{name} is missing in {argv[1]}")
        print(f"{name}: {'ok' if ok else 'MISSING'}")
    os.makedirs(os.path.dirname(argv[2]) or ".", exist_ok=True)
    ET.ElementTree(suite).write(argv[2], encoding="utf-8", xml_declaration=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
