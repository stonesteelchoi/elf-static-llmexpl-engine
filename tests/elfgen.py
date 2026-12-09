"""테스트용 ELF 를 바이트로 조립한다.

저장소에 실제 실행 파일을 넣지 않으려고 만든 것이다. 여기서 만든 파일은 헤더와 표만
갖춘 껍데기라서 실행되지 않는다(코드 자리에는 의미 없는 바이트가 들어 있다).
"""
from __future__ import annotations

import struct

ET_EXEC, ET_DYN = 2, 3
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_GNU_STACK = 1, 2, 3, 0x6474E551


def build_elf(*, bits: int = 64, little: bool = True, machine: int = 62, etype: int = ET_DYN,
              interp: str | bytes = "/lib64/ld-linux-x86-64.so.2", needed: tuple = ("libc.so.6",),
              imports: tuple = (), exports: tuple = (), local_funcs: tuple = (), rodata: bytes = b"",
              text: bytes = b"\x90" * 64, section_headers: bool = True, sysv_hash: bool = True,
              rwx: bool = False, exec_stack: bool = False, overlay: bytes = b"",
              text_name: str = ".text") -> bytes:
    """interp, needed, imports, exports 를 모두 비우면 정적 링크 파일이 된다."""
    e = "<" if little else ">"
    is64 = bits == 64
    ehsize, phentsize, shentsize = (64, 56, 64) if is64 else (52, 32, 40)
    dynamic = bool(interp or needed or imports or exports)
    raw = lambda s: s if isinstance(s, bytes) else s.encode("latin-1")   # noqa: E731

    def sym(name: int, info: int, shndx: int, value: int = 0) -> bytes:
        if is64:
            return struct.pack(e + "IBBHQQ", name, info, 0, shndx, value, 0)
        return struct.pack(e + "IIIBBH", name, value, 0, info, 0, shndx)

    def phdr(p_type: int, flags: int, offset: int, vaddr: int, filesz: int, memsz: int) -> bytes:
        if is64:
            return struct.pack(e + "IIQQQQQQ", p_type, flags, offset, vaddr, vaddr, filesz, memsz, 0x1000)
        return struct.pack(e + "IIIIIIII", p_type, offset, vaddr, vaddr, filesz, memsz, flags, 0x1000)

    def shdr(name: int, sh_type: int, flags: int, addr: int, offset: int, size: int, link: int = 0,
             entsize: int = 0) -> bytes:
        return struct.pack(e + ("IIQQQQIIQQ" if is64 else "IIIIIIIIII"),
                           name, sh_type, flags, addr, offset, size, link, 0, 1, entsize)

    # 섹션 순서를 먼저 정해 둔다(심볼이 섹션 번호를 가리키므로)
    order = [""]
    if interp:
        order.append(".interp")
    if dynamic:
        order += [".dynsym", ".dynstr"] + ([".hash"] if sysv_hash else [])
    order += [text_name, ".rodata"]
    if dynamic:
        order.append(".dynamic")
    if local_funcs:
        order += [".symtab", ".strtab"]
    order.append(".shstrtab")
    index = {n: i for i, n in enumerate(order)}

    n_ph = 2 + bool(interp) + dynamic
    base = 0x400000 if etype == ET_EXEC else 0
    body = bytearray(ehsize + n_ph * phentsize)
    place: dict[str, tuple[int, int]] = {}

    def add(name: str, blob: bytes) -> None:
        body.extend(b"\x00" * (-len(body) % 8))
        place[name] = (len(body), len(blob))
        body.extend(blob)

    if interp:
        add(".interp", raw(interp) + b"\x00")
    if dynamic:
        strtab = bytearray(b"\x00")
        offs: dict = {}
        for n in (*needed, *imports, *exports):
            if n not in offs:
                offs[n] = len(strtab)
                strtab += raw(n) + b"\x00"
        # 내놓는 심볼의 주소는 0 으로 둔다(해석에는 쓰이지 않는다)
        syms = sym(0, 0, 0) + b"".join(sym(offs[n], 0x12, 0) for n in imports)
        syms += b"".join(sym(offs[n], 0x12, index[text_name]) for n in exports)
        add(".dynsym", syms)
        add(".dynstr", bytes(strtab))          # 실제 파일처럼 심볼 표 바로 뒤에 문자열 표를 둔다
        n_syms = 1 + len(imports) + len(exports)
        if sysv_hash:
            add(".hash", struct.pack(e + f"{3 + n_syms}I", 1, n_syms, 0, *([0] * n_syms)))
    add(text_name, text)
    text_off = place[text_name][0]
    add(".rodata", rodata)
    if dynamic:
        tags = [(1, offs[n]) for n in needed]
        if sysv_hash:
            tags.append((4, base + place[".hash"][0]))
        tags += [(5, base + place[".dynstr"][0]), (6, base + place[".dynsym"][0]),
                 (10, place[".dynstr"][1]), (11, 24 if is64 else 16), (0, 0)]
        add(".dynamic", b"".join(struct.pack(e + ("qQ" if is64 else "iI"), t, v) for t, v in tags))
    load_end = len(body)
    if local_funcs:
        strtab = bytearray(b"\x00")
        syms = sym(0, 0, 0)
        for n in local_funcs:
            syms += sym(len(strtab), 0x12, index[text_name], base + text_off)
            strtab += raw(n) + b"\x00"
        add(".symtab", syms)
        add(".strtab", bytes(strtab))
    shstr = bytearray()
    name_off = {}
    for n in order:
        name_off[n] = len(shstr)
        shstr += raw(n) + b"\x00"
    add(".shstrtab", bytes(shstr))

    shoff = shnum = shstrndx = 0
    if section_headers:
        body.extend(b"\x00" * (-len(body) % 8))
        shoff, shnum, shstrndx = len(body), len(order), index[".shstrtab"]
        types = {".interp": (1, 2), ".dynstr": (3, 2), ".dynsym": (11, 2), ".hash": (5, 2),
                 text_name: (1, 6), ".rodata": (1, 2), ".dynamic": (6, 3), ".symtab": (2, 0),
                 ".strtab": (3, 0), ".shstrtab": (3, 0)}
        for n in order:
            if not n:
                body.extend(shdr(0, 0, 0, 0, 0, 0))
                continue
            off, size = place[n]
            sh_type, flags = types[n]
            link = {".dynsym": index.get(".dynstr", 0), ".symtab": index.get(".strtab", 0),
                    ".dynamic": index.get(".dynstr", 0)}.get(n, 0)
            entsize = (24 if is64 else 16) if n in (".dynsym", ".symtab") else 0
            body.extend(shdr(name_off[n], sh_type, flags, base + off if flags & 2 else 0, off, size, link, entsize))

    ph = b""
    if interp:
        ph += phdr(PT_INTERP, 4, place[".interp"][0], base + place[".interp"][0], place[".interp"][1], place[".interp"][1])
    ph += phdr(PT_LOAD, 7 if rwx else 5, 0, base, load_end, load_end)
    if dynamic:
        ph += phdr(PT_DYNAMIC, 6, place[".dynamic"][0], base + place[".dynamic"][0], place[".dynamic"][1], place[".dynamic"][1])
    ph += phdr(PT_GNU_STACK, 7 if exec_stack else 6, 0, 0, 0, 0)
    ident = b"\x7fELF" + bytes([2 if is64 else 1, 1 if little else 2, 1, 0]) + b"\x00" * 8
    ehdr = ident + struct.pack(e + ("HHIQQQIHHHHHH" if is64 else "HHIIIIIHHHHHH"), etype, machine, 1,
                               base + text_off, ehsize, shoff, 0, ehsize, phentsize, n_ph, shentsize, shnum, shstrndx)
    body[:len(ehdr)] = ehdr
    body[ehsize:ehsize + len(ph)] = ph
    return bytes(body) + overlay
