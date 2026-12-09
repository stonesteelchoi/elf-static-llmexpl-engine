"""파일 하나에 대한 구조화 보고서(JSON)와 사람이 읽는 글.

보고서는 판정(answer)과 근거(reasoning)를 나눠 싣는다. 근거는 두 층이다.
  1) 모델이 본 근거: TreeSHAP 기여도. 모델이 실제로 계산에 쓴 값이다.
  2) 파일에서 확인되는 증거: 가져오는 함수·문자열·구조. 모델과 무관하게 파일에 있는 사실이다.
글은 정해진 틀에 값을 채워 만든다. 생성 모델을 쓰지 않으므로 없는 내용을 지어내지 않는다.

모델 없이도 쓸 수 있다. 그때는 점수와 1)을 내지 않고 2)만 보고한다.

파일에서 나온 값(파일 이름, 함수 이름, 라이브러리 이름, 문자열, IoC, 해석 오류 글)은 글
보고서에서 코드 표기로 감싸고 URL 은 무력화해 적는다(textsafe.py). JSON 에는 원래 값을 둔다.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

import numpy as np

from . import __version__
from .evidence import collect
from .features import analyze, group_of
from .knowledge import BEHAVIORS
from .model import Engine
from .textsafe import code, defang, defang_schemes

GROUP_LABELS = {
    "gen": "파일·헤더 일반", "sec": "세그먼트·섹션 구조", "imp": "가져오는 함수·라이브러리", "str": "문자열",
    "env": "빌드 환경", "imph": "가져오는 함수 조합(해시)", "byte": "바이트 값 분포",
    "bent": "구간별 엔트로피 분포",
}
BULK_GROUPS = ("imph", "byte", "bent")   # 개별 특징에 이름 뜻이 없어 묶음으로만 보여 준다
LABELS = {
    "gen.elf_ok": "ELF 해석 성공", "gen.file_size": "파일 크기(바이트)", "gen.file_entropy": "파일 전체 엔트로피",
    "gen.is_exec": "위치 고정 실행 파일(ET_EXEC)", "gen.is_dyn": "위치 독립 파일(ET_DYN)",
    "gen.is_rel": "목적 파일(ET_REL)", "gen.is_core": "코어 덤프", "gen.has_interp": "인터프리터 지정됨",
    "gen.is_static": "정적 링크", "gen.is_pie": "PIE 실행 파일", "gen.n_segments": "세그먼트 수",
    "gen.n_sections": "섹션 수", "gen.no_section_headers": "섹션 헤더 표 없음",
    "gen.is_stripped": "심볼 표 제거됨", "gen.n_symtab": "심볼 표 항목 수",
    "gen.overlay_size": "덧붙은 데이터 크기", "gen.overlay_ratio": "덧붙은 데이터 비율",
    "gen.overlay_entropy": "덧붙은 데이터 엔트로피", "gen.entry_outside_load": "진입점이 세그먼트 밖",
    "gen.entry_segment_writable": "진입점 세그먼트가 쓰기 가능",
    "gen.entry_segment_not_exec": "진입점 세그먼트에 실행 권한 없음",
    "gen.entry_in_last_load": "진입점이 마지막 세그먼트", "gen.has_upx_mark": "UPX 표식 있음",
    "gen.is_go": "Go 로 빌드된 흔적", "gen.n_parse_notes": "해석 중 이상 수",
    "sec.n_load": "적재 세그먼트 수", "sec.n_load_exec": "실행 세그먼트 수",
    "sec.n_load_write": "쓰기 가능 세그먼트 수", "sec.n_load_rwx": "쓰기+실행 세그먼트 수",
    "sec.n_load_truncated": "파일 끝을 넘는 세그먼트 수", "sec.load_file_bytes": "적재 세그먼트 바이트",
    "sec.memsz_ratio_max": "메모리/파일 크기 비의 최댓값", "sec.exec_bytes": "실행 세그먼트 바이트",
    "sec.exec_frac": "실행 세그먼트가 파일에서 차지하는 비율",
    "sec.exec_entropy_max": "실행 세그먼트 최대 엔트로피", "sec.exec_entropy_mean": "실행 세그먼트 평균 엔트로피",
    "sec.data_entropy_max": "데이터 세그먼트 최대 엔트로피", "sec.entropy_max": "세그먼트 최대 엔트로피",
    "sec.entropy_min": "세그먼트 최소 엔트로피", "sec.entropy_mean": "세그먼트 평균 엔트로피",
    "sec.n_high_entropy": "엔트로피 7 초과 세그먼트 수", "sec.high_entropy_frac": "엔트로피 7 초과 세그먼트의 비율",
    "sec.entry_entropy": "진입점 세그먼트 엔트로피", "sec.has_gnu_stack": "스택 권한 표시 있음",
    "sec.stack_exec": "스택에 실행 권한", "sec.has_tls": "TLS 영역 있음", "sec.has_dynamic": "동적 구역 있음",
    "sec.n_sec_exec": "실행 섹션 수", "sec.n_sec_write": "쓰기 가능 섹션 수",
    "sec.n_sec_nobits": "파일에 내용 없는 섹션 수", "sec.n_sec_nonstandard_name": "표준이 아닌 섹션 이름 수",
    "sec.n_sec_packer_name": "패커 섹션 이름 수",
    "imp.n_needed": "필요한 라이브러리 수", "imp.n_imports": "가져오는 이름 수",
    "imp.n_exports": "내놓는 이름 수", "imp.n_suspicious": "행위 표에 걸린 함수 수",
    "imp.n_static_funcs": "파일 안에 이름이 남은 함수 수",
    "str.n_strings": "문자열 수", "str.mean_len": "문자열 평균 길이", "str.max_len": "가장 긴 문자열",
    "str.printable_frac": "문자열이 차지하는 비율", "str.n_url": "URL 수",
    "str.n_ipv4": "IP 주소 모양 문자열 수", "str.n_email": "메일 주소 수", "str.n_onion": "onion 주소 수",
    "str.n_path": "시스템 경로 수", "str.n_b64": "긴 base64 모양 문자열 수",
    "str.n_useragent": "User-Agent 문자열 수", "str.embedded_elf": "안에 들어 있는 다른 ELF 수",
    "env.is_64bit": "64비트", "env.is_big_endian": "빅 엔디언", "env.machine_x86": "x86 용",
    "env.machine_x64": "x86-64 용", "env.machine_arm": "ARM 용", "env.machine_aarch64": "AArch64 용",
    "env.machine_mips": "MIPS 용", "env.machine_ppc": "PowerPC 용", "env.machine_other": "그 밖의 CPU 용",
    "env.osabi_sysv": "OS ABI: System V", "env.osabi_gnu": "OS ABI: GNU/Linux", "env.osabi_other": "OS ABI: 그 밖",
    "env.has_build_id": "빌드 ID 있음", "env.has_comment": "컴파일러 주석 섹션 있음",
    "env.gcc_major": "GCC 주 버전", "env.has_debug_info": "디버그 정보 있음",
    "env.has_gnu_hash": "GNU 해시 표 있음", "env.has_sysv_hash": "SysV 해시 표 있음",
    "env.bind_now": "즉시 바인딩(BIND_NOW)", "env.has_relro": "RELRO 있음", "env.has_rpath": "RPATH/RUNPATH 있음",
    "env.interp_glibc": "glibc 로더", "env.interp_musl": "musl 로더", "env.interp_uclibc": "uClibc 로더",
    "env.interp_android": "안드로이드 로더",
}
LIMITS = [
    "정적 분석만 한다. 실행 중에 풀리는 코드나 내려받는 내용은 보지 못한다.",
    "정적 링크에 심볼까지 지운 파일은 함수 이름 근거가 없다. 문자열과 구조만 본다.",
    "행위 증거는 그 기능을 가졌다는 뜻이지 악의가 있다는 뜻이 아니다.",
    "IoC의 verified 는 파일 안에 있고 형식이 유효하다는 뜻이다. 외부 조회는 하지 않는다.",
]
LIMIT_NO_MODEL = "모델 없이 실행했다. 증거가 적다는 것이 정상 파일이라는 뜻은 아니다."
LIMIT_MODEL = "점수는 학습 데이터셋의 분포에 맞춰져 있다. 다른 출처의 파일에서는 문턱이 맞지 않을 수 있다."


def describe(name: str) -> str:
    if name in LABELS:
        return LABELS[name]
    head, _, tail = name.partition(".")
    if tail.startswith("b.") and tail[2:] in BEHAVIORS:
        kind = "함수 수" if head == "imp" else "문자열 패턴 수"
        return f"{BEHAVIORS[tail[2:]][0]} 관련 {kind}"
    if head == "imp" and tail.startswith("lib."):
        return f"{tail[4:]} 라이브러리 필요 여부"
    if head == "sec" and tail.startswith("has_"):
        return f".{tail[4:]} 섹션 있음"
    return name


def _reasons(engine: Engine, vector: np.ndarray, contrib: np.ndarray, top: int = 8) -> dict:
    x = vector[engine.used]
    items: list[dict] = []
    bulk: dict[str, float] = {}
    by_group: dict[str, float] = {}
    for name, value, c in zip(engine.names, x, contrib):
        g = group_of(name)
        by_group[g] = by_group.get(g, 0.0) + float(c)
        if g in BULK_GROUPS:
            bulk[g] = bulk.get(g, 0.0) + float(c)
        elif c != 0:
            items.append({"feature": name, "label": describe(name), "value": float(value), "contribution": float(c)})
    items += [{"feature": f"{g}.*", "label": GROUP_LABELS[g] + " (묶음 합계)", "value": None, "contribution": c}
              for g, c in bulk.items() if c != 0]
    pos = sorted((i for i in items if i["contribution"] > 0), key=lambda i: -i["contribution"])[:top]
    neg = sorted((i for i in items if i["contribution"] < 0), key=lambda i: i["contribution"])[:top]
    return {"unit": "로그 오즈", "toward_malicious": pos, "toward_benign": neg,
            "by_group": {g: round(v, 4) for g, v in sorted(by_group.items(), key=lambda kv: -abs(kv[1]))}}


def build(path: Path, engine: Engine | None = None) -> dict:
    """engine 이 None 이면 점수 없이 증거만 담는다."""
    data = Path(path).read_bytes()
    an = analyze(data)
    rep: dict = {
        "engine": {"name": "elf-static-engine", "version": __version__,
                   "model_variant": engine.variant if engine is not None else None},
        "file": {"name": Path(path).name, "size": an.size, "sha256": hashlib.sha256(data).hexdigest(), **an.info},
    }
    if not an.elf_ok:
        rep["verdict"] = {"label": "판정 불가", "score": None,
                          "reason": "ELF 파일로 해석되지 않아 점수를 내지 않는다", "detail": an.error}
    elif engine is None:
        rep["verdict"] = {"label": "점수 없음", "score": None,
                          "reason": "모델을 지정하지 않아 점수를 내지 않는다. 아래 증거만 보고한다"}
    else:
        contrib, base = engine.contributions(an.vector)
        score = engine.score(an.vector)
        rep["verdict"] = {"label": engine.label(score), "score": score,
                          "thresholds": {"malicious_at_or_above": engine.thr_mal, "benign_at_or_below": engine.thr_ben}}
        rep["reasoning"] = {"base_value": base, **_reasons(engine, an.vector, contrib)}
        rep["explanation_check"] = engine.explanation_check(an.vector, contrib)
    rep.update(collect(an))
    rep["limits"] = [LIMIT_NO_MODEL, *LIMITS] if engine is None else [*LIMITS, LIMIT_MODEL]
    return rep


def _fmt(value) -> str:
    if value is None:
        return ""
    value = float(value) + 0.0   # -0.0 을 0 으로
    return f"{value:.0f}" if value.is_integer() else f"{value:.3g}"


def render(rep: dict) -> str:
    f, v = rep["file"], rep["verdict"]
    model = rep["engine"]["model_variant"]
    lines = [
        "# ELF 정적 분석 보고서",
        f"- 파일: {code(f['name'])} ({f['size']:,} 바이트)",
        f"- SHA-256: {f['sha256']}",
    ]
    if f.get("elf_kind"):
        kind = [f["elf_kind"], f["file_type"], f["linking"], "심볼 제거됨" if f["stripped"] else "심볼 있음"]
        if f.get("is_go"):
            kind.append("Go")
        lines.append("- 형식: " + ", ".join(kind))
        if f.get("interpreter"):
            lines.append(f"- 인터프리터: {code(defang_schemes(f['interpreter'][:200]))}")
        if f.get("needed"):
            more = f" 외 {len(f['needed']) - 8}개" if len(f["needed"]) > 8 else ""
            lines.append("- 필요한 라이브러리: " + ", ".join(code(defang_schemes(n[:100])) for n in f["needed"][:8]) + more)
    lines += [
        f"- 엔진: {rep['engine']['name']} {rep['engine']['version']}, " + (f"모델 {model}" if model else "모델 없음"),
        "", "## 판정",
    ]
    if v["score"] is None:
        lines.append(f"**{v['label']}**: {v['reason']}" + (f" ({code(v['detail'])})" if v.get("detail") else ""))
    else:
        t = v["thresholds"]
        lines.append(f"**{v['label']}** (악성 점수 {v['score']:.3f}; {t['malicious_at_or_above']:.3f} 이상이면 악성 의심, "
                     f"{t['benign_at_or_below']:.3f} 이하면 정상 추정)")
        r = rep["reasoning"]
        lines += ["", "## 모델이 본 근거 (TreeSHAP, 로그 오즈)", "악성 쪽으로 민 특징:"]
        lines += [f"- {i['contribution']:+.2f}  {i['label']}" + (f" = {_fmt(i['value'])}" if i["value"] is not None else "")
                  for i in r["toward_malicious"]] or ["- 없음"]
        lines.append("정상 쪽으로 민 특징:")
        lines += [f"- {i['contribution']:+.2f}  {i['label']}" + (f" = {_fmt(i['value'])}" if i["value"] is not None else "")
                  for i in r["toward_benign"]] or ["- 없음"]
        lines.append("묶음별 합계: " + ", ".join(f"{GROUP_LABELS[g]} {c:+.2f}" for g, c in r["by_group"].items()))
        c = rep["explanation_check"]
        lines += ["", "## 설명 점검"]
        if "score_before" in c:
            lines += [
                f"**{c['status']}**",
                f"- 판정 쪽 상위 특징 {c['k']}개를 {c['replaced_with']}으로 바꾸면 점수 {c['score_before']:.3f} -> {c['score_after_top']:.3f}",
                f"- 무작위 특징 {c['k']}개를 바꾸면({c['repeats']}회 평균) {c['score_before']:.3f} -> {c['score_after_random_mean']:.3f}",
                f"- 무작위가 상위 특징만큼 점수를 움직인 비율: {c['random_ge_top_frac']:.0%}",
            ]
        else:
            lines.append(f"{c['status']}: {c['reason']}")
    lines += ["", "## 파일에서 확인되는 행위 증거"]

    def short(s: dict) -> str:
        if s.get("function"):
            return code(s["function"])
        if s.get("value"):
            return code(defang_schemes(s["value"][:60]))
        return s.get("text", "")   # evidence.py 가 만든 문장. 안의 이름은 이미 감싸져 있다

    weak = [b for b in rep["behaviors"] if b["strength"] == "약함"]
    for b in rep["behaviors"]:
        if b["strength"] == "약함":
            continue
        techs = ", ".join(f"{t['id']} {t['name']}" for t in b["techniques"])
        lines.append(f"- [{b['strength']}] {b['label']} ({techs})")
        for s in b["support"][:6]:
            if s["type"] == "import":
                lines.append(f"    - 가져오는 함수 {code(s['function'])}")
            elif s["type"] == "symbol":
                lines.append(f"    - 파일 안에 든 함수 {code(s['function'])} (정적 링크라 라이브러리에 딸려 온 것일 수 있다)")
            elif s["type"] == "string":
                lines.append(f"    - 문자열 (오프셋 {s['offset']}, {s['occurrences']}곳): "
                             f"{code(defang_schemes(s['value'][:100]))}")
            else:
                lines.append(f"    - {s['text']}")
        if b["caution"]:
            lines.append(f"    - 주의: {b['caution']}")
    if weak:
        lines.append("- [약함] 단독으로는 의미가 작은 단서: " + "; ".join(
            f"{b['label']}({', '.join(short(s) for s in b['support'][:2])})" for b in weak))
    if not rep["behaviors"]:
        lines.append("- 표에 해당하는 증거 없음")
    else:
        lines.append("- 위 항목은 그 기능을 가졌다는 뜻이다. 정상 프로그램에도 나타난다.")
    lines += ["", "## 구조 이상"]
    lines += [f"- {a['text']}" for a in rep["anomalies"]] or ["- 없음"]
    lines += ["", "## IoC 후보"]
    lines += [f"- [{i['status']}] {i['kind']} {code(defang(i['kind'], i['value'][:120]))} (오프셋 {i['offset']}, {i['note']})"
              for i in rep["iocs"]] or ["- 없음"]
    lines += ["", "## 한계"] + [f"- {x}" for x in rep["limits"]]
    return "\n".join(lines) + "\n"
