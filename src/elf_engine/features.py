"""ELF 파일 바이트 -> 이름 있는 정적 특징 벡터.

파일을 실행하지 않는다. 바이트를 읽고 ELF 구조를 해석할 뿐이다.
특징 이름의 접두어가 묶음(그룹)이다.

    gen.   파일·헤더 일반            sec.   세그먼트·섹션 구조와 엔트로피
    imp.   가져오는 함수·라이브러리  str.   문자열 통계·패턴
    env.   빌드 환경 단서            imph.  가져오는 함수 조합(해시)
    byte.  바이트 값 분포            bent.  구간별 엔트로피 분포

env. 묶음(CPU 종류, 32/64비트, 바이트 순서, 컴파일러 버전, 빌드 ID, 링커 옵션)은 "코드가
무엇을 하는가"가 아니라 "어떤 기기용으로 무엇으로 빌드했는가"를 말한다. 리눅스 악성코드
데이터는 IoT 기기용(MIPS·ARM, 정적 링크) 파일이 많고 정상 파일은 PC용(x86-64, 동적 링크)이
많아서 이것만으로 갈릴 수 있다. 그래서 기본 모델은 이 묶음을 빼고 학습한다.
"""
from __future__ import annotations

import bisect
import itertools
import re
import zlib
from dataclasses import dataclass, field

import numpy as np

from . import elf as E
from .knowledge import (
    API_BEHAVIORS, API_RULES, COUNT_PATTERNS, IOC_PATTERNS, KNOWN_LIBS, PACKER_SECTIONS,
    STRING_BEHAVIORS, STRING_RULES, UPX_MARKS, is_standard_section, lib_stem, norm_api,
)

MAX_ANALYZE = 32 * 1024 * 1024   # 문자열·엔트로피 창 분석 상한(바이트)
CHUNK = 8 * 1024 * 1024          # 1024의 배수
HASH_DIM = 256
MAX_KEEP = 2000                  # 패턴별로 보관할 일치 항목 수 상한

_ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
_GCC_RE = re.compile(r"GCC: \([^)]{0,80}\) (\d+)\.")


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", name)


GEN = [
    "elf_ok", "file_size", "file_entropy", "is_exec", "is_dyn", "is_rel", "is_core", "has_interp",
    "is_static", "is_pie", "n_segments", "n_sections", "no_section_headers", "is_stripped", "n_symtab",
    "overlay_size", "overlay_ratio", "overlay_entropy", "entry_outside_load", "entry_segment_writable",
    "entry_segment_not_exec", "entry_in_last_load", "has_upx_mark", "is_go", "n_parse_notes",
]
SEC = [
    "n_load", "n_load_exec", "n_load_write", "n_load_rwx", "n_load_truncated", "load_file_bytes",
    "memsz_ratio_max", "exec_bytes", "exec_frac", "exec_entropy_max", "exec_entropy_mean",
    "data_entropy_max", "entropy_max", "entropy_min", "entropy_mean", "n_high_entropy",
    "high_entropy_frac", "entry_entropy", "has_gnu_stack", "stack_exec", "has_tls", "has_dynamic",
    "n_sec_exec", "n_sec_write", "n_sec_nobits", "n_sec_nonstandard_name", "n_sec_packer_name",
    "has_text", "has_rodata", "has_data", "has_bss", "has_plt", "has_got", "has_init_array", "has_eh_frame",
]
IMP = (
    ["n_needed", "n_imports", "n_exports", "n_suspicious", "n_static_funcs"]
    + [f"b.{b}" for b in API_BEHAVIORS]
    + [f"lib.{_safe(lib)}" for lib in KNOWN_LIBS]
)
STR = (
    ["n_strings", "mean_len", "max_len", "printable_frac", "n_url", "n_ipv4", "n_email", "n_onion",
     "n_path", "n_b64", "n_useragent", "embedded_elf"]
    + [f"b.{b}" for b in STRING_BEHAVIORS]
)
ENV = [
    "is_64bit", "is_big_endian", "machine_x86", "machine_x64", "machine_arm", "machine_aarch64",
    "machine_mips", "machine_ppc", "machine_other", "osabi_sysv", "osabi_gnu", "osabi_other",
    "has_build_id", "has_comment", "gcc_major", "has_debug_info", "has_gnu_hash", "has_sysv_hash",
    "bind_now", "has_relro", "has_rpath", "interp_glibc", "interp_musl", "interp_uclibc", "interp_android",
]

FEATURE_NAMES: list[str] = (
    [f"gen.{n}" for n in GEN] + [f"sec.{n}" for n in SEC] + [f"imp.{n}" for n in IMP]
    + [f"str.{n}" for n in STR] + [f"env.{n}" for n in ENV]
    + [f"imph.{i:03d}" for i in range(HASH_DIM)]
    + [f"byte.hist_{i:02x}" for i in range(256)]
    + [f"bent.e{e:02d}_n{b:02d}" for e in range(16) for b in range(16)]
)
N_NAMED = len(GEN) + len(SEC) + len(IMP) + len(STR) + len(ENV)
N_FEATURES = len(FEATURE_NAMES)
_INDEX = {n: i for i, n in enumerate(FEATURE_NAMES)}
assert len(_INDEX) == N_FEATURES, "특징 이름이 겹친다"


@dataclass
class Analysis:
    """파일 하나의 정적 분석 결과. vector 만 학습에 쓰고 나머지는 보고서 근거로 쓴다."""
    size: int
    elf_ok: bool = False
    error: str = ""
    vector: np.ndarray = field(default_factory=lambda: np.zeros(N_FEATURES, dtype=np.float32))
    imports: list[str] = field(default_factory=list)          # 동적으로 가져오는 함수·변수 이름
    static_funcs: list[str] = field(default_factory=list)     # 파일 안에 정의된 함수 이름(.symtab)
    needed: list[str] = field(default_factory=list)
    segments: list[dict] = field(default_factory=list)
    sections: list[dict] = field(default_factory=list)
    info: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)            # 해석하다 만난 이상
    matches: dict[str, list[tuple[str, int]]] = field(default_factory=dict)  # 종류 -> [(값, 파일 오프셋)]
    behavior_strings: dict[str, list[tuple[str, int, int]]] = field(default_factory=dict)  # 행위 -> [(값, 오프셋, 가중치)]


def _entropy(counts: np.ndarray) -> float:
    total = int(counts.sum())
    if total == 0:
        return 0.0
    p = counts[counts > 0] / total
    return float(-(p * np.log2(p)).sum())


def _hist(arr: np.ndarray) -> np.ndarray:
    hist = np.zeros(256, dtype=np.int64)
    for i in range(0, len(arr), CHUNK):
        hist += np.bincount(arr[i:i + CHUNK], minlength=256)
    return hist


def _byte_entropy_hist(arr: np.ndarray) -> np.ndarray:
    """EMBER 방식: 2048바이트 창(1024 간격)마다 상위 4비트 분포의 엔트로피를 재서
    (엔트로피 구간 16) x (상위 4비트 값 16) 표에 누적한다."""
    a = arr[:MAX_ANALYZE]
    out = np.zeros((16, 16), dtype=np.float64)
    n = len(a)
    if n == 0:
        return out
    step = 1024
    nblocks = (n + step - 1) // step
    counts = np.zeros((nblocks, 16), dtype=np.int64)
    for i in range(0, n, CHUNK):
        seg = a[i:i + CHUNK]
        nb = (len(seg) + step - 1) // step
        idx = (np.arange(len(seg), dtype=np.int64) // step) * 16 + (seg >> 4)
        counts[i // step:i // step + nb] = np.bincount(idx, minlength=nb * 16).reshape(nb, 16)
    win = counts if nblocks == 1 else counts[:-1] + counts[1:]
    tot = np.maximum(win.sum(axis=1, keepdims=True), 1)
    p = win / tot
    with np.errstate(divide="ignore", invalid="ignore"):
        h = -np.where(p > 0, p * np.log2(p), 0.0).sum(axis=1) * 2.0   # 0..8
    hb = np.minimum((h * 2).astype(np.int64), 15)
    np.add.at(out, hb, win)
    return out


def _collect_strings(view: bytes) -> tuple[str, list[int], list[int]]:
    """ASCII 문자열을 줄바꿈으로 이어 붙인 묶음과, 위치 역산용 배열을 돌려준다."""
    offs: list[int] = []
    texts: list[str] = []
    for m in _ASCII_RE.finditer(view):
        offs.append(m.start())
        texts.append(m.group().decode("ascii"))
    starts = list(itertools.accumulate((len(t) + 1 for t in texts), initial=0))[:-1]
    return "\n".join(texts), starts, offs


def analyze(data: bytes) -> Analysis:
    """바이트 -> Analysis. 예외를 던지지 않고 error 에 적는다(ELF 가 아니어도 벡터는 만든다)."""
    an = Analysis(size=len(data))
    f: dict[str, float] = {}
    size = len(data)
    arr = np.frombuffer(data, dtype=np.uint8)

    # ---- 바이트 분포 (ELF 여부와 무관)
    hist = _hist(arr)
    f["gen.file_size"] = size
    f["gen.file_entropy"] = _entropy(hist)
    bent = _byte_entropy_hist(arr)
    vec = an.vector
    base = N_NAMED + HASH_DIM
    if size:
        vec[base:base + 256] = hist / size
        vec[base + 256:base + 512] = (bent / max(bent.sum(), 1)).ravel()

    # ---- 문자열
    view = data if size <= MAX_ANALYZE else data[:MAX_ANALYZE]
    blob, starts, offs = _collect_strings(view)

    def file_offset(pos: int) -> int:
        i = bisect.bisect_right(starts, pos) - 1
        return offs[i] + (pos - starts[i])

    n_str = len(starts)
    f["str.n_strings"] = n_str
    if n_str:
        total_chars = len(blob) - (n_str - 1)
        lens = np.diff(np.asarray(starts + [len(blob) + 1])) - 1
        f["str.mean_len"] = total_chars / n_str
        f["str.max_len"] = int(lens.max())
        f["str.printable_frac"] = min(1.0, total_chars / max(len(view), 1))
    for kind, pat in IOC_PATTERNS.items():
        found = [(m.group(), m.start()) for m in pat.finditer(blob)]
        f[f"str.n_{kind}"] = len(found)
        an.matches[kind] = [(v, file_offset(p)) for v, p in found[:MAX_KEEP]]
    for kind, pat in COUNT_PATTERNS.items():
        f[f"str.n_{kind}"] = sum(1 for _ in pat.finditer(blob))
    for beh, weight, pat in STRING_RULES:
        found = [(m.group(), m.start()) for m in pat.finditer(blob)]
        f[f"str.b.{beh}"] = f.get(f"str.b.{beh}", 0) + len(found)
        if found:
            an.behavior_strings.setdefault(beh, []).extend(
                (v[:200], file_offset(p), weight) for v, p in found[:50])
    f["str.embedded_elf"] = max(0, data.count(b"\x7fELF", 0, MAX_ANALYZE) - (1 if data[:4] == b"\x7fELF" else 0))
    f["gen.has_upx_mark"] = int(any(mark in view for mark in UPX_MARKS))

    # ---- ELF 구조
    try:
        parsed = E.parse(data)
        _elf_features(parsed, arr, size, f, an, blob)
        an.elf_ok = True
        f["gen.elf_ok"] = 1
    except E.ElfError as exc:
        an.error = f"ELF 형식 아님: {exc}"
    except Exception as exc:  # noqa: BLE001 - 손상 파일은 어떤 예외든 낼 수 있다
        an.error = f"ELF 해석 중 오류: {type(exc).__name__}: {exc}"

    for name, value in f.items():
        vec[_INDEX[name]] = value
    np.nan_to_num(vec, copy=False, nan=0.0, posinf=3.0e38, neginf=-3.0e38)
    return an


def _flags(p_flags: int) -> str:
    return ("r" if p_flags & E.PF_R else "-") + ("w" if p_flags & E.PF_W else "-") + ("x" if p_flags & E.PF_X else "-")


def _elf_features(p: E.Elf, arr: np.ndarray, size: int, f: dict, an: Analysis, blob: str) -> None:
    an.notes = list(p.notes)
    an.imports, an.static_funcs, an.needed = p.imports, p.static_funcs, p.needed
    f["gen.n_parse_notes"] = len(p.notes)
    f["gen.is_exec"] = int(p.etype == E.ET_EXEC)
    f["gen.is_dyn"] = int(p.etype == E.ET_DYN)
    f["gen.is_rel"] = int(p.etype == E.ET_REL)
    f["gen.is_core"] = int(p.etype == E.ET_CORE)
    f["gen.has_interp"] = int(bool(p.interp))
    is_static = p.etype in (E.ET_EXEC, E.ET_DYN) and not p.interp and not p.has_dynamic
    f["gen.is_static"] = int(is_static)
    is_pie = p.etype == E.ET_DYN and (bool(p.interp) or p.flag_pie)
    f["gen.is_pie"] = int(is_pie)
    f["gen.n_segments"] = len(p.segments)
    f["gen.n_sections"] = len(p.sections)
    f["gen.no_section_headers"] = int(not p.section_headers_ok)
    f["gen.is_stripped"] = int(not p.has_symtab)
    f["gen.n_symtab"] = p.n_symtab
    sec_names = [s.name for s in p.sections]
    is_go = ".gopclntab" in sec_names or ".note.go.buildid" in sec_names or "Go build ID:" in blob or "go.buildid" in blob
    f["gen.is_go"] = int(is_go)

    # ---- 세그먼트
    segs: list[dict] = []
    loads = p.load_segments()
    for s in p.segments:
        if s.type != E.PT_LOAD:
            continue
        end = min(s.offset + s.filesz, size)
        chunk = arr[s.offset:end] if 0 <= s.offset < size else arr[:0]
        segs.append({
            "flags": _flags(s.flags), "offset": s.offset, "filesz": s.filesz, "memsz": s.memsz, "vaddr": s.vaddr,
            "exec": bool(s.flags & E.PF_X), "write": bool(s.flags & E.PF_W),
            "entropy": _entropy(_hist(chunk)) if len(chunk) else 0.0,
            "truncated": s.filesz > 0 and s.offset + s.filesz > size,
            "has_entry": s.memsz > 0 and s.vaddr <= p.entry < s.vaddr + s.memsz,
        })
    an.segments = segs
    ex = [s for s in segs if s["exec"]]
    da = [s for s in segs if not s["exec"]]
    f["sec.n_load"] = len(segs)
    f["sec.n_load_exec"] = len(ex)
    f["sec.n_load_write"] = sum(s["write"] for s in segs)
    f["sec.n_load_rwx"] = sum(s["write"] and s["exec"] for s in segs)
    f["sec.n_load_truncated"] = sum(s["truncated"] for s in segs)
    f["sec.load_file_bytes"] = sum(s["filesz"] for s in segs)
    f["sec.memsz_ratio_max"] = min(1.0e4, max((s["memsz"] / s["filesz"] for s in segs if s["filesz"] > 0), default=0.0))
    f["sec.exec_bytes"] = sum(s["filesz"] for s in ex)
    f["sec.exec_frac"] = min(1.0, f["sec.exec_bytes"] / max(size, 1))
    f["sec.exec_entropy_max"] = max((s["entropy"] for s in ex), default=0.0)
    f["sec.exec_entropy_mean"] = float(np.mean([s["entropy"] for s in ex])) if ex else 0.0
    f["sec.data_entropy_max"] = max((s["entropy"] for s in da), default=0.0)
    ents = [s["entropy"] for s in segs if s["filesz"] > 0]
    f["sec.entropy_max"] = max(ents, default=0.0)
    f["sec.entropy_min"] = min(ents, default=0.0)
    f["sec.entropy_mean"] = float(np.mean(ents)) if ents else 0.0
    high = [s for s in segs if s["entropy"] > 7.0 and s["filesz"] > 0]
    f["sec.n_high_entropy"] = len(high)
    f["sec.high_entropy_frac"] = min(1.0, sum(s["filesz"] for s in high) / max(size, 1))
    stack = next((s for s in p.segments if s.type == E.PT_GNU_STACK), None)
    f["sec.has_gnu_stack"] = int(stack is not None)
    f["sec.stack_exec"] = int(stack is not None and bool(stack.flags & E.PF_X))
    f["sec.has_tls"] = int(any(s.type == E.PT_TLS for s in p.segments))
    f["sec.has_dynamic"] = int(p.has_dynamic)
    ep = next((i for i, s in enumerate(segs) if s["has_entry"]), -1)
    has_entry_point = p.entry != 0 and p.etype in (E.ET_EXEC, E.ET_DYN)
    f["gen.entry_outside_load"] = int(has_entry_point and ep < 0)
    if ep >= 0 and has_entry_point:
        f["gen.entry_segment_writable"] = int(segs[ep]["write"])
        f["gen.entry_segment_not_exec"] = int(not segs[ep]["exec"])
        f["gen.entry_in_last_load"] = int(len(segs) > 1 and ep == len(segs) - 1)
        f["sec.entry_entropy"] = segs[ep]["entropy"]

    # ---- 섹션
    secs: list[dict] = []
    for s in p.sections:
        nobits = s.type == E.SHT_NOBITS
        secs.append({"name": s.name, "offset": s.offset, "size": s.size, "nobits": nobits,
                     "exec": bool(s.flags & E.SHF_EXECINSTR), "write": bool(s.flags & E.SHF_WRITE)})
    an.sections = secs
    lower = [s["name"].lower() for s in secs]
    f["sec.n_sec_exec"] = sum(s["exec"] for s in secs)
    f["sec.n_sec_write"] = sum(s["write"] for s in secs)
    f["sec.n_sec_nobits"] = sum(s["nobits"] for s in secs)
    f["sec.n_sec_nonstandard_name"] = sum(not is_standard_section(s["name"]) for s in secs)
    f["sec.n_sec_packer_name"] = sum(n in PACKER_SECTIONS for n in lower)
    for nm in ("text", "rodata", "data", "bss", "plt", "got", "init_array", "eh_frame"):
        f[f"sec.has_{nm}"] = int(f".{nm}" in sec_names)

    # ---- 오버레이: 세그먼트·섹션·헤더 표 어디에도 속하지 않는 파일 끝부분
    ends = [s.offset + s.filesz for s in p.segments if s.filesz]
    ends += [s.offset + s.size for s in p.sections if s.type != E.SHT_NOBITS and s.size]
    if p.shoff:
        ends.append(p.shoff + max(len(p.sections), p.shnum) * p.shentsize)
    if p.phoff:
        ends.append(p.phoff + p.phnum * p.phentsize)
    end = min(max(ends, default=0), size)
    ov_size = size - end if 0 < end < size else 0
    f["gen.overlay_size"] = ov_size
    f["gen.overlay_ratio"] = ov_size / max(size, 1)
    f["gen.overlay_entropy"] = _entropy(_hist(arr[end:end + CHUNK])) if ov_size else 0.0

    # ---- 가져오는 함수·라이브러리
    stems = {lib_stem(n) for n in p.needed}
    f["imp.n_needed"] = len(p.needed)
    f["imp.n_imports"] = len(p.imports)
    f["imp.n_exports"] = p.n_exports
    f["imp.n_static_funcs"] = len(p.static_funcs)
    for lib in KNOWN_LIBS:
        f[f"imp.lib.{_safe(lib)}"] = int(lib in stems)
    hit: dict[str, set[str]] = {}
    hashed = np.zeros(HASH_DIM, dtype=np.float32)
    for func in p.imports:
        key = norm_api(func)
        rule = API_RULES.get(key)
        if rule:
            hit.setdefault(rule[0], set()).add(key)
        hashed[zlib.crc32(func.encode("latin-1", "replace")) % HASH_DIM] += 1
    if is_static:                       # 정적 링크 파일은 가져오는 함수가 없어서 안에 든 함수 이름을 본다
        for func in p.static_funcs:
            key = norm_api(func)
            rule = API_RULES.get(key)
            if rule:
                hit.setdefault(rule[0], set()).add(key)
    for b in API_BEHAVIORS:
        f[f"imp.b.{b}"] = len(hit.get(b, ()))
    f["imp.n_suspicious"] = sum(len(v) for v in hit.values())
    an.vector[N_NAMED:N_NAMED + HASH_DIM] = hashed

    # ---- 빌드 환경 단서 (env.)
    f["env.is_64bit"] = int(p.bits == 64)
    f["env.is_big_endian"] = int(not p.little)
    m = p.machine
    known = {"x86": m == 3, "x64": m == 62, "arm": m == 40, "aarch64": m == 183, "mips": m in (8, 10),
             "ppc": m in (20, 21)}
    for name, on in known.items():
        f[f"env.machine_{name}"] = int(on)
    f["env.machine_other"] = int(not any(known.values()))
    f["env.osabi_sysv"] = int(p.osabi == 0)
    f["env.osabi_gnu"] = int(p.osabi == 3)
    f["env.osabi_other"] = int(p.osabi not in (0, 3))
    f["env.has_build_id"] = int(p.has_build_id)
    f["env.has_comment"] = int(".comment" in sec_names)
    gcc = _GCC_RE.search(blob)
    f["env.gcc_major"] = int(gcc.group(1)) if gcc else 0
    f["env.has_debug_info"] = int(any(n.startswith((".debug_", ".zdebug_")) for n in sec_names))
    f["env.has_gnu_hash"] = int(p.has_gnu_hash)
    f["env.has_sysv_hash"] = int(p.has_sysv_hash)
    f["env.bind_now"] = int(p.bind_now)
    f["env.has_relro"] = int(any(s.type == E.PT_GNU_RELRO for s in p.segments))
    f["env.has_rpath"] = int(bool(p.rpath))
    interp = p.interp
    f["env.interp_glibc"] = int("ld-linux" in interp or "ld.so" in interp or "ld64.so" in interp)
    f["env.interp_musl"] = int("ld-musl" in interp)
    f["env.interp_uclibc"] = int("ld-uClibc" in interp)
    f["env.interp_android"] = int("/system/bin/linker" in interp)

    link = "정적 링크" if is_static else "동적 링크" if p.interp or p.has_dynamic else "링크 정보 없음"
    kind = {E.ET_EXEC: "실행 파일", E.ET_DYN: "PIE 실행 파일" if is_pie else "공유 라이브러리",
            E.ET_REL: "목적 파일", E.ET_CORE: "코어 덤프"}.get(p.etype, f"종류 {p.etype}")
    an.info = {
        "elf_kind": f"ELF{p.bits} {p.machine_name}", "file_type": kind, "linking": link,
        "byte_order": "little" if p.little else "big", "entry_point": p.entry,
        "interpreter": p.interp or None, "needed": p.needed[:50], "stripped": not p.has_symtab,
        "n_imports": len(p.imports), "section_headers": p.section_headers_ok,
        "overlay_offset": end if ov_size else None, "overlay_size": ov_size, "is_go": bool(is_go),
        "upx_mark": bool(f["gen.has_upx_mark"]), "stack_exec": bool(f["sec.stack_exec"]),
        "has_entry_point": has_entry_point,
    }


def group_of(name: str) -> str:
    return name.split(".", 1)[0]
