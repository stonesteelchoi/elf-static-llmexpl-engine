"""파일에서 나온 글자를 글 보고서에 안전하게 싣는다.

분석 대상 파일의 문자열과 이름은 그 파일을 만든 쪽이 정한 값이다. 그대로 Markdown 에
넣으면 이미지·링크·HTML 로 해석될 수 있고(원격 이미지를 불러오는 뷰어라면 보고서를
여는 것만으로 바깥 서버에 접속한다), URL 은 실수로 눌릴 수 있다. 그래서 글 보고서에서는

  - 제어 문자와 글자 방향을 바꾸는 문자를 눈에 보이는 이스케이프로 바꾸고,
  - 값을 코드 표기 안에 넣어 Markdown 으로 해석되지 않게 하고,
  - URL·IP·메일 주소는 hxxp, [.], [@] 로 무력화해 적는다.

JSON 보고서에는 원래 값을 그대로 둔다. 그 값을 화면에 보여 주는 쪽이 이스케이프해야 한다.
"""
from __future__ import annotations

import re
import unicodedata

_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_SCHEME_RE = re.compile(r"(?i)\b(?:https?|ftp)(?=://)")
_SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}
_URL_RE = re.compile(r"(?is)([a-z][a-z0-9+.-]*)://([^/?#]*)(.*)")


def clean(text: str) -> str:
    """제어 문자, 줄 구분 문자, 방향 제어 문자(U+202E 등)를 보이는 이스케이프로 바꾼다."""
    out: list[str] = []
    for ch in text:
        if unicodedata.category(ch) in _UNSAFE_CATEGORIES:
            out.append(f"\\x{ord(ch):02x}" if ord(ch) < 0x100 else f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def code(text: str) -> str:
    """Markdown 코드 표기. 안의 내용은 Markdown·HTML 로 해석되지 않는다.

    내용에 백틱이 있으면 그보다 긴 백틱 줄로 감싸므로 안에서 표기를 끝낼 수 없다.
    """
    t = clean(text)
    if not t:
        return "(빈 값)"
    longest = max((len(m.group()) for m in re.finditer(r"`+", t)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if t[0] in "` " or t[-1] in "` " else ""
    return f"{fence}{pad}{t}{pad}{fence}"


def defang_schemes(text: str) -> str:
    """글 안의 http://, https://, ftp:// 를 hxxp://, hxxps://, fxp:// 로 바꾼다."""
    return _SCHEME_RE.sub(lambda m: _SCHEMES[m.group().lower()], text)


def defang(kind: str, value: str) -> str:
    """IoC 값을 눌러도 열리지 않는 표기로 바꾼다. 사람이 읽고 되돌릴 수 있다."""
    if kind == "url":
        m = _URL_RE.fullmatch(value)
        if m:
            scheme, host, rest = m.groups()
            host = host.replace(".", "[.]").replace("@", "[@]")
            return f"{_SCHEMES.get(scheme.lower(), scheme)}://{host}{defang_schemes(rest)}"
    elif kind in ("ipv4", "onion"):
        return value.replace(".", "[.]")
    elif kind == "email":
        local, at, domain = value.rpartition("@")
        if at:
            return f"{local}[@]{domain.replace('.', '[.]')}"
    return defang_schemes(value)
