"""이 저장소의 ELF 해석기를 pyelftools 와 대조하고, 증거 층이 무엇을 내는지 센다.

    python tools/crosscheck.py 폴더 [폴더 ...] [--recursive] [--json 결과.json]

폴더 안의 파일을 읽기 전용으로 열어 바이트만 읽는다. 실행하지 않고 아무것도 쓰지 않는다
(--json 으로 지정한 결과 파일은 예외). 같은 내용의 파일은 한 번만 센다.
pyelftools 가 필요하다(pip install -e ".[check]").
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from elftools.elf.elffile import ELFFile
from elftools.elf.dynamic import DynamicSection, DynamicSegment
from elftools.elf.sections import SymbolTableSection

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from elf_engine import elf as E  # noqa: E402
from elf_engine.evidence import collect  # noqa: E402
from elf_engine.features import MAX_ANALYZE, analyze  # noqa: E402


def reference(path_bytes: bytes) -> dict:
    """pyelftools 로 읽은 값."""
    import io
    ef = ELFFile(io.BytesIO(path_bytes))
    out = {
        "bits": ef.elfclass, "little": ef.little_endian, "machine": ef.header["e_machine"],
        "etype": ef.header["e_type"], "entry": ef.header["e_entry"],
        "n_segments": ef.num_segments(), "n_sections": ef.num_sections(),
        "section_names": [s.name for s in ef.iter_sections()],
        "interp": "", "needed": [], "imports": set(), "n_exports": 0, "has_symtab": False,
    }
    for seg in ef.iter_segments():
        if seg["p_type"] == "PT_INTERP":
            out["interp"] = seg.get_interp_name()
    dyn = next((s for s in ef.iter_segments() if isinstance(s, DynamicSegment)), None)
    if dyn is None:
        dyn = next((s for s in ef.iter_sections() if isinstance(s, DynamicSection)), None)
    if dyn is not None:
        out["needed"] = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
    for sec in ef.iter_sections():
        if not isinstance(sec, SymbolTableSection):
            continue
        if sec["sh_type"] == "SHT_SYMTAB":
            out["has_symtab"] = True
            continue
        for s in sec.iter_symbols():
            if s["st_shndx"] == "SHN_UNDEF":
                if s.name:
                    out["imports"].add(s.name[:E.MAX_NAME])     # 이 저장소는 이름을 MAX_NAME 글자에서 자른다
            elif s["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK") and s["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT"):
                out["n_exports"] += 1
    return out


def ours(data: bytes) -> dict:
    p = E.parse(data)
    return {
        "bits": p.bits, "little": p.little, "machine": p.machine, "etype": p.etype, "entry": p.entry,
        "n_segments": len(p.segments), "n_sections": len(p.sections),
        "section_names": [s.name for s in p.sections], "interp": p.interp, "needed": p.needed,
        "imports": set(p.imports), "n_exports": p.n_exports, "has_symtab": p.has_symtab,
    }


_MACHINE = {"EM_386": 3, "EM_X86_64": 62, "EM_ARM": 40, "EM_AARCH64": 183, "EM_MIPS": 8, "EM_PPC": 20,
            "EM_PPC64": 21, "EM_RISCV": 243, "EM_S390": 22, "EM_SPARC": 2, "EM_SPARCV9": 43, "EM_BPF": 247}
_ETYPE = {"ET_REL": 1, "ET_EXEC": 2, "ET_DYN": 3, "ET_CORE": 4}


def compare(a: dict, b: dict) -> list[str]:
    """a = 이 저장소, b = pyelftools. 다른 항목 이름을 돌려준다."""
    b = dict(b, machine=_MACHINE.get(b["machine"], b["machine"]), etype=_ETYPE.get(b["etype"], b["etype"]))
    return [k for k in a if a[k] != b[k]]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("dirs", nargs="+", type=Path)
    ap.add_argument("--recursive", action="store_true")
    ap.add_argument("--json", type=Path)
    ap.add_argument("--limit", type=int, default=0, help="폴더마다 읽을 파일 수 상한(0 = 전부)")
    ap.add_argument("--skip-reference", action="store_true", help="pyelftools 대조를 건너뛰고 증거 층만 센다")
    a = ap.parse_args()

    seen: set[str] = set()
    stats = Counter()
    mismatches: list[dict] = []
    strong = Counter()
    medium = Counter()
    anomalies = Counter()
    kinds = Counter()
    parse_notes = Counter()
    verified_hosts = Counter()
    examples: dict[str, list[str]] = {}
    seconds = 0.0
    for d in a.dirs:
        try:
            paths = sorted(d.rglob("*") if a.recursive else d.iterdir())
        except OSError as exc:
            print(f"열 수 없는 폴더: {d} ({exc})", file=sys.stderr)
            continue
        taken = 0
        for path in paths:
            if a.limit and taken >= a.limit:
                break
            try:
                if not path.is_file() or path.stat().st_size > MAX_ANALYZE:
                    continue
                with open(path, "rb") as fh:
                    if fh.read(4) != b"\x7fELF":
                        stats["not_elf"] += 1
                        continue
                    data = b"\x7fELF" + fh.read()
            except OSError:
                stats["unreadable"] += 1
                continue
            digest = hashlib.sha256(data).hexdigest()
            if digest in seen:
                stats["duplicate"] += 1
                continue
            seen.add(digest)
            taken += 1
            stats["elf"] += 1
            t0 = time.perf_counter()
            an = analyze(data)
            ev = collect(an)
            seconds += time.perf_counter() - t0
            if not an.elf_ok:
                stats["our_parse_failed"] += 1
                mismatches.append({"file": path.name, "diff": ["parse"], "error": an.error})
                continue
            kinds[f"{an.info['elf_kind']}, {an.info['file_type']}, {an.info['linking']}"] += 1
            for n in an.notes:
                parse_notes[n.split("(")[0]] += 1
            try:
                diff = [] if a.skip_reference else compare(ours(data), reference(data))
            except Exception as exc:  # noqa: BLE001 - 기준 도구가 못 읽는 파일
                stats["reference_failed"] += 1
                mismatches.append({"file": path.name, "diff": ["reference"], "error": f"{type(exc).__name__}: {exc}"})
                diff = []
            else:
                stats["compared"] += not a.skip_reference
            if diff:
                stats["mismatch"] += 1
                mismatches.append({"file": path.name, "diff": diff})
            levels = {b["strength"] for b in ev["behaviors"]}
            stats["with_strong"] += "강함" in levels
            stats["with_medium_or_strong"] += bool(levels & {"강함", "보통"})
            stats["with_anomaly"] += bool(ev["anomalies"])
            stats["with_verified_ioc"] += any(i["status"] == "verified" for i in ev["iocs"])
            for b in ev["behaviors"]:
                if b["strength"] == "강함":
                    strong[b["behavior"]] += 1
                    examples.setdefault(b["behavior"], [])
                    if len(examples[b["behavior"]]) < 5:
                        examples[b["behavior"]].append(path.name)
                elif b["strength"] == "보통":
                    medium[b["behavior"]] += 1
            for x in ev["anomalies"]:
                anomalies[x["code"]] += 1
            hosts = set()
            for i in ev["iocs"]:
                if i["status"] != "verified":
                    continue
                if i["kind"] == "url":
                    hosts.add(urlsplit(i["value"]).hostname or "?")
                elif i["kind"] == "email":
                    hosts.add(i["value"].rsplit("@", 1)[-1].lower())
                else:
                    hosts.add(f"({i['kind']})")
            verified_hosts.update(hosts)                    # 파일 수로 센다
    result = {
        "counts": dict(stats), "seconds_per_file": round(seconds / max(stats["elf"], 1), 4),
        "kinds": dict(kinds.most_common()), "strong_behaviors": dict(strong.most_common()),
        "medium_behaviors": dict(medium.most_common()), "anomalies": dict(anomalies.most_common()),
        "parse_notes": dict(parse_notes.most_common()), "strong_examples": examples,
        "verified_hosts_by_files": dict(verified_hosts.most_common(25)),
        "mismatches": mismatches[:200],
    }
    text = json.dumps(result, ensure_ascii=False, indent=1)
    if a.json:
        a.json.write_text(text, encoding="utf-8")
    sys.stdout.reconfigure(errors="replace")
    print(text if not a.json else json.dumps(result["counts"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
