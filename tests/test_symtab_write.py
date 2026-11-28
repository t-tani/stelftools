"""A written function symbol must read back as *defined*: an address no
section covers (an ELF shipped without a section header table) gets
``SHN_ABS``, not ``SHN_UNDEF``, which readers skip as an import."""

import io
import struct

from elftools.elf.elffile import ELFFile

from stelftools.elf.symtab_write import SHN_ABS, append_symtab, section_index_for_addr


def _elf32_be_no_sht():
    ident = b"\x7fELF" + bytes([1, 2, 1, 0]) + b"\x00" * 8
    # e_type, e_machine (MIPS), e_version, e_entry, e_phoff, e_shoff, e_flags,
    # e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx
    hdr = struct.pack(">HHIIIIIHHHHHH", 2, 8, 1, 0x10000000, 0, 0, 0, 52, 32, 0, 40, 0, 0)
    return ident + hdr + b"\x00" * 64


def test_uncovered_address_is_written_as_an_absolute_defined_symbol():
    data = _elf32_be_no_sht()
    shndx = section_index_for_addr(data, 0x1010c730)
    assert shndx == SHN_ABS
    out = append_symtab(data, [(0x1010c730, shndx, "read_int")])
    symtab = ELFFile(io.BytesIO(out)).get_section_by_name(".symtab")
    assert symtab is not None
    (sym,) = [s for s in symtab.iter_symbols() if s.name]
    assert sym.name == "read_int"
    assert sym["st_value"] == 0x1010c730
    assert sym["st_shndx"] == "SHN_ABS"
    assert sym["st_info"]["type"] == "STT_FUNC"
