"""ELF 헤더·세그먼트·섹션·동적 정보를 읽는 작은 해석기. 표준 라이브러리의 struct 만 쓴다.

분석 대상은 일부러 망가뜨린 파일일 수 있다. 그래서

  - 모든 오프셋과 개수를 파일 크기와 상한에 맞춰 확인하고,
  - 읽을 수 없는 부분은 건너뛴 뒤 notes 에 적고,
  - ELF 가 아니거나 헤더조차 읽을 수 없을 때만 ElfError 를 낸다.

섹션 헤더는 실행에 필요 없어서 악성 파일에서 자주 지워지거나 깨져 있다. 세그먼트(프로그램 헤더)와
동적 구역만으로도 필요한 라이브러리와 가져오는 함수 이름을 읽을 수 있게 했다.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

MAX_SEGMENTS = 1024
MAX_SECTIONS = 4096
MAX_DYNAMIC = 8192
MAX_SYMBOLS = 100_000
MAX_NAME = 256

PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE, PT_TLS = 1, 2, 3, 4, 7
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
PF_X, PF_W, PF_R = 1, 2, 4
SHT_SYMTAB, SHT_STRTAB, SHT_DYNAMIC, SHT_NOTE, SHT_NOBITS, SHT_DYNSYM = 2, 3, 6, 7, 8, 11
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 1, 2, 4
ET_REL, ET_EXEC, ET_DYN, ET_CORE = 1, 2, 3, 4
DT_NULL, DT_NEEDED, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT = 0, 1, 4, 5, 6, 10, 11
DT_SONAME, DT_RPATH, DT_RUNPATH, DT_FLAGS, DT_BIND_NOW = 14, 15, 29, 30, 24
DT_GNU_HASH, DT_FLAGS_1 = 0x6FFFFEF5, 0x6FFFFFFB
DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 0x8, 0x1, 0x08000000

MACHINES = {
    2: "SPARC", 3: "x86", 4: "m68k", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 22: "s390",
    40: "ARM", 42: "SuperH", 43: "SPARC64", 50: "IA-64", 62: "x86-64", 93: "ARC", 183: "AArch64",
    243: "RISC-V", 247: "BPF", 258: "LoongArch",
}


class ElfError(ValueError):
    """ELF 로 읽을 수 없다."""


@dataclass
class Segment:
    type: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int


@dataclass
class Section:
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    entsize: int


@dataclass
class Elf:
    bits: int
    little: bool
    osabi: int
    etype: int
    machine: int
    entry: int
    phoff: int
    shoff: int
    phnum: int
    shnum: int
    phentsize: int
    shentsize: int
    segments: list[Segment] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    interp: str = ""
    needed: list[str] = field(default_factory=list)
    soname: str = ""
    rpath: list[str] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)       # 동적 심볼 중 정의가 없는 것(가져오는 이름)
    n_exports: int = 0                                     # 동적 심볼 중 밖으로 내놓는 것
    n_dynsym: int = 0
    static_funcs: list[str] = field(default_factory=list)  # .symtab 의 함수 이름(지워지지 않았을 때)
    n_symtab: int = 0
    has_symtab: bool = False
    has_dynamic: bool = False
    bind_now: bool = False
    flag_pie: bool = False
    has_gnu_hash: bool = False
    has_sysv_hash: bool = False
    has_build_id: bool = False
    section_headers_ok: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def machine_name(self) -> str:
        return MACHINES.get(self.machine, f"machine {self.machine}")

    def load_segments(self) -> list[Segment]:
        return [s for s in self.segments if s.type == PT_LOAD]

    def vaddr_to_offset(self, vaddr: int) -> int | None:
        for s in self.segments:
            if s.type == PT_LOAD and s.vaddr <= vaddr < s.vaddr + s.filesz:
                return s.offset + (vaddr - s.vaddr)
        return None


def _cstr(data: bytes, start: int, end: int | None = None) -> str:
    """start 에서 시작하는 NUL 종료 문자열. 범위를 벗어나거나 너무 길면 자른다."""
    size = len(data)
    if not 0 <= start < size:
        return ""
    limit = min(size, start + MAX_NAME, end if end is not None else size)
    stop = data.find(b"\x00", start, limit)
    return data[start:stop if stop >= 0 else limit].decode("latin-1")


def parse(data: bytes) -> Elf:
    size = len(data)
    if size < 16 or data[:4] != b"\x7fELF":
        raise ElfError("ELF 표식(7f 45 4c 46)이 없다")
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2):
        raise ElfError(f"알 수 없는 ELF 종류(EI_CLASS={ei_class})")
    if ei_data not in (1, 2):
        raise ElfError(f"알 수 없는 바이트 순서(EI_DATA={ei_data})")
    bits, little = (32 if ei_class == 1 else 64), ei_data == 1
    e = "<" if little else ">"
    is64 = bits == 64
    ehdr = struct.Struct(e + ("HHIQQQIHHHHHH" if is64 else "HHIIIIIHHHHHH"))
    if size < 16 + ehdr.size:
        raise ElfError("ELF 헤더가 잘려 있다")
    (etype, machine, _ver, entry, phoff, shoff, _flags, _ehsize, phentsize, phnum,
     shentsize, shnum, shstrndx) = ehdr.unpack_from(data, 16)
    elf = Elf(bits=bits, little=little, osabi=data[7], etype=etype, machine=machine, entry=entry,
              phoff=phoff, shoff=shoff, phnum=phnum, shnum=shnum, phentsize=phentsize, shentsize=shentsize)
    note = elf.notes.append

    # ---- 프로그램 헤더(세그먼트)
    phdr = struct.Struct(e + ("IIQQQQQQ" if is64 else "IIIIIIII"))
    if phnum and phoff:
        if phentsize < phdr.size:
            note(f"프로그램 헤더 항목 크기가 이상하다({phentsize})")
        else:
            if phnum > MAX_SEGMENTS:
                note(f"세그먼트가 너무 많아 앞의 {MAX_SEGMENTS}개만 읽었다({phnum})")
            for i in range(min(phnum, MAX_SEGMENTS)):
                off = phoff + i * phentsize
                if off + phdr.size > size:
                    note("프로그램 헤더 표가 파일 끝을 넘어간다")
                    break
                v = phdr.unpack_from(data, off)
                if is64:
                    p_type, p_flags, p_offset, p_vaddr, _pa, p_filesz, p_memsz, _al = v
                else:
                    p_type, p_offset, p_vaddr, _pa, p_filesz, p_memsz, p_flags, _al = v
                elf.segments.append(Segment(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz))

    # ---- 섹션 헤더
    shdr = struct.Struct(e + ("IIQQQQIIQQ" if is64 else "IIIIIIIIII"))
    raw_sections: list[tuple] = []
    if shoff and shentsize >= shdr.size and shoff + shdr.size <= size:
        first = shdr.unpack_from(data, shoff)
        count = shnum or first[5]              # e_shnum 이 0 이면 0번 섹션의 sh_size 가 실제 개수
        strndx = first[6] if shstrndx == 0xFFFF else shstrndx
        if count > MAX_SECTIONS:
            note(f"섹션이 너무 많아 앞의 {MAX_SECTIONS}개만 읽었다({count})")
        complete = True
        for i in range(min(count, MAX_SECTIONS)):
            off = shoff + i * shentsize
            if off + shdr.size > size:
                note("섹션 헤더 표가 파일 끝을 넘어간다")
                complete = False
                break
            raw_sections.append(shdr.unpack_from(data, off))
        str_off = str_end = 0
        if 0 < strndx < len(raw_sections):
            str_off = raw_sections[strndx][4]
            str_end = min(size, str_off + raw_sections[strndx][5])
        elif raw_sections:
            note("섹션 이름 표를 찾을 수 없다")
        for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _info, _al, sh_entsize in raw_sections:
            name = _cstr(data, str_off + sh_name, str_end) if str_end > str_off else ""
            elf.sections.append(Section(name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize))
        elf.section_headers_ok = complete and len(raw_sections) > 1
    elif shoff or shnum:
        note("섹션 헤더 표를 읽을 수 없다")

    # ---- 인터프리터
    for s in elf.segments:
        if s.type == PT_INTERP:
            elf.interp = _cstr(data, s.offset, s.offset + s.filesz)
            break

    _parse_dynamic(data, elf, e, is64)
    _parse_symtab(data, elf, e, is64)
    _parse_notes(data, elf, e)
    return elf


def _sym_struct(e: str, is64: bool) -> struct.Struct:
    return struct.Struct(e + ("IBBHQQ" if is64 else "IIIBBH"))


def _read_symbols(data: bytes, off: int, count: int, sym: struct.Struct, is64: bool):
    """(이름 오프셋, 종류, 묶음, 섹션 번호) 를 차례로 낸다."""
    size = len(data)
    for i in range(min(count, MAX_SYMBOLS)):
        o = off + i * sym.size
        if o < 0 or o + sym.size > size:
            return
        v = sym.unpack_from(data, o)
        if is64:
            st_name, st_info, _other, st_shndx = v[0], v[1], v[2], v[3]
        else:
            st_name, st_info, st_shndx = v[0], v[3], v[5]
        yield st_name, st_info & 0xF, st_info >> 4, st_shndx


def _parse_dynamic(data: bytes, elf: Elf, e: str, is64: bool) -> None:
    size = len(data)
    dyn = struct.Struct(e + ("qQ" if is64 else "iI"))
    seg = next((s for s in elf.segments if s.type == PT_DYNAMIC), None)
    if seg is not None:
        start, length = seg.offset, seg.filesz
    else:
        sec = next((s for s in elf.sections if s.type == SHT_DYNAMIC), None)
        if sec is None:
            return
        start, length = sec.offset, sec.size
    elf.has_dynamic = True
    tags: dict[int, int] = {}
    name_offs: dict[int, list[int]] = {DT_NEEDED: [], DT_RPATH: [], DT_RUNPATH: [], DT_SONAME: []}
    for i in range(min(length // dyn.size, MAX_DYNAMIC)):
        o = start + i * dyn.size
        if o < 0 or o + dyn.size > size:
            elf.notes.append("동적 구역이 파일 끝을 넘어간다")
            break
        tag, val = dyn.unpack_from(data, o)
        if tag == DT_NULL:
            break
        if tag in name_offs:
            name_offs[tag].append(val)
        else:
            tags.setdefault(tag, val)
    elf.has_gnu_hash = DT_GNU_HASH in tags
    elf.has_sysv_hash = DT_HASH in tags
    elf.bind_now = (DT_BIND_NOW in tags or bool(tags.get(DT_FLAGS, 0) & DF_BIND_NOW)
                    or bool(tags.get(DT_FLAGS_1, 0) & DF_1_NOW))
    elf.flag_pie = bool(tags.get(DT_FLAGS_1, 0) & DF_1_PIE)

    str_off = elf.vaddr_to_offset(tags[DT_STRTAB]) if DT_STRTAB in tags else None
    str_end = None
    if str_off is None:                      # 주소로 못 찾으면 섹션에서 찾는다
        sec = next((s for s in elf.sections if s.name == ".dynstr"), None)
        if sec is not None:
            str_off, str_end = sec.offset, min(size, sec.offset + sec.size)
    elif DT_STRSZ in tags:
        str_end = min(size, str_off + tags[DT_STRSZ])
    if str_off is None:
        if name_offs[DT_NEEDED] or DT_SYMTAB in tags:
            elf.notes.append("동적 문자열 표를 찾을 수 없다")
        return

    def name(at: int) -> str:
        return _cstr(data, str_off + at, str_end)

    elf.needed = [n for n in (name(v) for v in name_offs[DT_NEEDED]) if n]
    elf.rpath = [n for n in (name(v) for v in name_offs[DT_RPATH] + name_offs[DT_RUNPATH]) if n]
    elf.soname = next((name(v) for v in name_offs[DT_SONAME]), "")

    # 동적 심볼: 섹션이 있으면 섹션에서, 없으면 동적 구역의 주소에서 읽는다
    sym = _sym_struct(e, is64)
    sec = next((s for s in elf.sections if s.type == SHT_DYNSYM), None)
    if sec is not None and sec.size:
        sym_off, count = sec.offset, sec.size // sym.size
    elif DT_SYMTAB in tags and (off := elf.vaddr_to_offset(tags[DT_SYMTAB])) is not None:
        sym_off = off
        count = 0
        hash_off = elf.vaddr_to_offset(tags[DT_HASH]) if DT_HASH in tags else None
        if hash_off is not None and hash_off + 8 <= size:
            count = struct.unpack_from(e + "II", data, hash_off)[1]      # nchain = 심볼 수
        elif str_off > sym_off:
            count = (str_off - sym_off) // sym.size                        # 흔한 배치: 심볼 표 바로 뒤가 문자열 표
        if count == 0:
            elf.notes.append("동적 심볼 수를 알 수 없다")
    else:
        return
    seen: set[str] = set()
    for st_name, st_type, st_bind, st_shndx in _read_symbols(data, sym_off, count, sym, is64):
        elf.n_dynsym += 1
        if st_shndx == 0:
            n = name(st_name) if st_name else ""
            if n and n not in seen:
                seen.add(n)
                elf.imports.append(n)
        elif st_bind in (1, 2) and st_type in (1, 2):
            elf.n_exports += 1


def _parse_symtab(data: bytes, elf: Elf, e: str, is64: bool) -> None:
    sec = next((s for s in elf.sections if s.type == SHT_SYMTAB), None)
    if sec is None or not sec.size:
        return
    elf.has_symtab = True
    sym = _sym_struct(e, is64)
    elf.n_symtab = sec.size // sym.size
    if not 0 < sec.link < len(elf.sections):
        return
    strtab = elf.sections[sec.link]
    str_end = min(len(data), strtab.offset + strtab.size)
    seen: set[str] = set()
    for st_name, st_type, _bind, st_shndx in _read_symbols(data, sec.offset, elf.n_symtab, sym, is64):
        if st_type == 2 and st_shndx != 0 and st_name:        # 이 파일 안에 정의된 함수
            n = _cstr(data, strtab.offset + st_name, str_end)
            if n and n not in seen:
                seen.add(n)
                elf.static_funcs.append(n)


def _parse_notes(data: bytes, elf: Elf, e: str) -> None:
    """GNU build-id 노트가 있는지 본다."""
    size = len(data)
    if any(s.name == ".note.gnu.build-id" for s in elf.sections):
        elf.has_build_id = True
        return
    spans = [(s.offset, s.filesz) for s in elf.segments if s.type == PT_NOTE]
    for start, length in spans:
        o, end = start, min(size, start + length)
        for _ in range(64):
            if o < 0 or o + 12 > end:
                break
            namesz, descsz, ntype = struct.unpack_from(e + "III", data, o)
            if namesz > 256 or descsz > 65536:
                break
            if ntype == 3 and data[o + 12:o + 12 + namesz] == b"GNU\x00":
                elf.has_build_id = True
                return
            o += 12 + ((namesz + 3) & ~3) + ((descsz + 3) & ~3)
