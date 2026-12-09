"""판정과 별개로, 파일 안에서 직접 확인되는 증거를 모은다.

모델 점수는 "왜"를 말해 주지 않고, SHAP 은 특징 이름까지만 말해 준다. 여기서는
분석가가 그대로 따라가 확인할 수 있는 것만 적는다.

    행위 증거  가져오는 함수, 파일 안에 든 함수 이름, 문자열(파일 오프셋 포함) -> 행위 -> ATT&CK 기법
    구조 이상  세그먼트·진입점·섹션 헤더·오버레이에서 보이는 비정상
    IoC 후보   문자열에서 뽑은 URL·IP 등에 검증 라벨을 붙인 것

모든 항목은 근거 위치(함수 이름 또는 파일 오프셋)를 달고 있다. 근거가 없는 주장은
만들지 않는다. 증거는 "이런 기능을 가졌다"는 뜻이지 "악성이다"는 뜻이 아니다.

여기서 만드는 문장(text)에 들어가는 섹션 이름은 코드 표기로 감싼다. 함수 이름,
문자열, IoC 값은 원래 값 그대로 돌려주고, 글 보고서를 만들 때 report.py 가 감싼다.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from .features import Analysis
from .knowledge import (
    API_RULES, BEHAVIORS, BENIGN_HOST_SUFFIXES, PACKER_SECTIONS, RESERVED_HOSTS, RESERVED_TLDS, TECHNIQUES, norm_api,
)
from .textsafe import code

_HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")


def _strength(total: int) -> str:
    return "강함" if total >= 5 else "보통" if total >= 3 else "약함"


def collect_behaviors(an: Analysis) -> list[dict]:
    found: dict[str, dict] = {}

    def add(beh: str, key: str, weight: int, support: dict) -> None:
        slot = found.setdefault(beh, {"seen": {}, "support": []})
        if key in slot["seen"]:
            return
        slot["seen"][key] = weight
        slot["support"].append(support)

    for func in an.imports:
        key = norm_api(func)
        rule = API_RULES.get(key)
        if rule:
            add(rule[0], f"api:{key}", rule[1], {"type": "import", "function": func, "weight": rule[1]})
    if an.info.get("linking") == "정적 링크":      # 정적 링크 파일은 안에 든 함수 이름이 유일한 단서다
        for func in an.static_funcs:
            key = norm_api(func)
            rule = API_RULES.get(key)
            if rule:
                add(rule[0], f"api:{key}", rule[1], {"type": "symbol", "function": func, "weight": rule[1]})
    for beh, items in an.behavior_strings.items():
        best = max(items, key=lambda it: it[2])
        add(beh, "string", best[2], {"type": "string", "value": best[0], "offset": best[1],
                                     "weight": best[2], "occurrences": len(items)})

    # 패킹: 구조에서 보이는 단서
    if an.info.get("upx_mark"):
        add("packing", "upx", 4, {"type": "structure", "weight": 4, "text": "UPX 패커의 표식 문자열이 있다"})
    for s in an.sections:
        if s["name"].lower() in PACKER_SECTIONS:
            add("packing", f"sec:{s['name']}", 4, {"type": "structure", "weight": 4,
                "text": f"패커가 쓰는 섹션 이름 {code(s['name'])} (파일 오프셋 {s['offset']})"})
    for s in an.segments:
        if s["exec"] and s["entropy"] > 7.2 and s["filesz"] >= 4096:
            add("packing", f"ent:{s['offset']}", 2, {"type": "structure", "weight": 2,
                "text": f"실행 세그먼트(오프셋 {s['offset']})의 엔트로피 {s['entropy']:.2f} (7.2 초과)"})
        if s["exec"] and s["write"] and s["filesz"] and s["memsz"] > 4 * s["filesz"]:
            add("packing", f"grow:{s['offset']}", 2, {"type": "structure", "weight": 2,
                "text": f"쓰기+실행 세그먼트(오프셋 {s['offset']})가 파일에는 {s['filesz']}바이트, 메모리에는 {s['memsz']}바이트"})

    out = []
    for beh, slot in found.items():
        label, techs, caution = BEHAVIORS[beh]
        total = sum(slot["seen"].values())
        out.append({
            "behavior": beh, "label": label, "strength": _strength(total), "weight_sum": total,
            "techniques": [{"id": t, "name": TECHNIQUES[t]} for t in techs],
            "caution": caution, "support": slot["support"],
        })
    out.sort(key=lambda b: -b["weight_sum"])
    return out


def collect_anomalies(an: Analysis) -> list[dict]:
    if not an.elf_ok:
        return []
    out: list[dict] = []
    segs = an.segments
    for s in segs:
        if s["exec"] and s["write"]:
            out.append({"code": "rwx_segment", "text": f"세그먼트(오프셋 {s['offset']})가 쓰기와 실행을 함께 허용한다"})
        if s["truncated"]:
            out.append({"code": "truncated_segment", "text": f"세그먼트(오프셋 {s['offset']})가 파일 끝을 넘어간다"})
    if an.info.get("has_entry_point"):
        ep = next((s for s in segs if s["has_entry"]), None)
        if ep is None:
            out.append({"code": "entry_outside", "text": "진입점이 어느 세그먼트에도 속하지 않는다"})
        elif not ep["exec"]:
            out.append({"code": "entry_not_exec", "text": f"진입점이 실행 권한 없는 세그먼트(오프셋 {ep['offset']})에 있다"})
    if an.info.get("stack_exec"):
        out.append({"code": "exec_stack", "text": "스택에 실행 권한이 있다"})
    if not an.info.get("section_headers"):
        out.append({"code": "no_section_headers",
                    "text": "섹션 헤더 표가 없거나 읽을 수 없다(실행에는 지장이 없지만 분석 도구를 방해한다)"})
    ov = an.info.get("overlay_size") or 0
    if ov and ov > 0.5 * an.size:
        out.append({"code": "large_overlay",
                    "text": f"어느 구역에도 속하지 않는 덧붙은 데이터가 파일의 {100 * ov / an.size:.0f}% (오프셋 {an.info.get('overlay_offset')})"})
    out.extend({"code": "parse_note", "text": f"해석 중 이상: {n}"} for n in an.notes[:8])
    return out


def _check_host(host: str) -> tuple[str, str]:
    host = host.lower().rstrip(".")
    try:
        return _check_ip(host)
    except ValueError:
        pass
    if not _HOST_RE.match(host):
        return "invalid", "호스트 이름 형식이 아님"
    if host.rsplit(".", 1)[-1] in RESERVED_TLDS or any(host == r or host.endswith("." + r) for r in RESERVED_HOSTS):
        return "valid-unverified", "실제로 쓰이지 않는 예약된 이름"
    if any(host == s or host.endswith("." + s) for s in BENIGN_HOST_SUFFIXES):
        return "valid-unverified", "도움말·라이선스 안내 때문에 정상 파일에도 흔한 호스트"
    return "verified", "형식이 유효한 외부 호스트"


def _check_ip(text: str) -> tuple[str, str]:
    ip = ipaddress.ip_address(text)   # 형식이 틀리면 ValueError
    octets = [int(o) for o in text.split(".")] if ip.version == 4 else []
    if not ip.is_global:
        return "valid-unverified", "사설·루프백·예약 대역"
    if octets and (octets[1:] == [0, 0, 0] or (max(octets) <= 20 and len(set(octets)) > 1)):
        return "valid-unverified", "버전 번호일 가능성이 큼"
    if octets and octets[0] <= 2 and octets[1] < 40:
        # 2.5.29.14 같은 인증서 OID가 IP 모양으로 잡힌다. 실제 IP일 수도 있어 버리지는 않는다.
        return "valid-unverified", "OID(인증서 식별자)일 가능성이 큼"
    return "verified", "형식이 유효한 공개 IP"


def validate_ioc(kind: str, value: str) -> tuple[str, str]:
    """(라벨, 설명). 라벨은 verified / valid-unverified / invalid.

    verified 는 "파일 안에 실제로 있고 형식이 유효한 외부 지표"라는 뜻이다. 악성으로
    확인됐다는 뜻이 아니다. 이 엔진은 외부 조회를 하지 않는다.
    """
    try:
        if kind == "ipv4":
            return _check_ip(value)
        if kind == "url":
            host = urlsplit(value).hostname
            return _check_host(host) if host else ("invalid", "호스트가 없는 URL")
        if kind == "email":
            status, note = _check_host(value.rsplit("@", 1)[1])
            return status, note.replace("호스트", "메일 도메인")
        if kind == "onion":
            return "verified", "onion 주소 형식"
    except ValueError:
        return "invalid", "형식 오류"
    return "valid-unverified", "파일 안 위치만 확인"


def collect_iocs(an: Analysis, kinds: tuple[str, ...] = ("url", "ipv4", "email", "onion"),
                 per_kind: int = 15) -> list[dict]:
    rank = {"verified": 0, "valid-unverified": 1, "invalid": 2}
    out: list[dict] = []
    for kind in kinds:
        seen: dict[str, dict] = {}
        for value, offset in an.matches.get(kind, []):
            value = value.rstrip(".,;)")
            if value in seen:
                seen[value]["occurrences"] += 1
                continue
            status, note = validate_ioc(kind, value)
            seen[value] = {"kind": kind, "value": value[:300], "offset": offset, "status": status,
                           "note": note, "occurrences": 1}
        items = sorted(seen.values(), key=lambda d: (rank[d["status"]], d["offset"]))
        out.extend(items[:per_kind])
    return out


def collect(an: Analysis) -> dict:
    return {"behaviors": collect_behaviors(an), "anomalies": collect_anomalies(an), "iocs": collect_iocs(an)}
