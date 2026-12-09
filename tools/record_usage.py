"""사용 예시 GIF(docs/usage.gif)를 만든다.

화면을 찍는 것이 아니라, 아래 명령을 실제로 실행해 받은 출력을 터미널 모양으로 그린다.
출력 글자는 손대지 않는다. 타자 속도와 멈춤 시간만 보기 좋게 정한 것이다.

    python tools/record_usage.py                      # 모델 없이(증거만)
    python tools/record_usage.py --model models/v0    # 학습한 모델이 있을 때

Pillow 가 필요하다(pip install -e ".[docs]"). 글꼴은 Windows 기본 글꼴을 쓴다.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import unicodedata
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
W, H, PAD, TITLE_H, LINE_H, BASE = 960, 680, 14, 30, 20, 15
BG, BAR, FG = (16, 18, 24), (38, 42, 54), (212, 212, 212)
C_PROMPT, C_CMD, C_NOTE, C_TITLE = (120, 170, 255), (255, 255, 255), (110, 190, 120), (170, 176, 190)
PROMPT = "PS> "


class Term:
    def __init__(self, ascii_font: Path, wide_font: Path) -> None:
        self.fa = ImageFont.truetype(str(ascii_font), 15)
        self.fw = ImageFont.truetype(str(wide_font), 15)
        self.adv = self.fa.getlength("M")
        self.cols = int((W - 2 * PAD) / self.adv)
        self.rows_max = (H - TITLE_H - 2 * PAD) // LINE_H
        self.rows: list[list[tuple[str, tuple]]] = []
        self.frames: list[Image.Image] = []
        self.durations: list[int] = []

    @staticmethod
    def width(ch: str) -> int:
        return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1

    def wrap(self, line: str) -> list[str]:
        out, cur, used = [], "", 0
        for ch in line.expandtabs(4):
            w = self.width(ch)
            if used + w > self.cols:
                out.append(cur)
                cur, used = "", 0
            cur += ch
            used += w
        out.append(cur)
        return out

    def render(self, cursor: bool) -> Image.Image:
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        d.rectangle([0, 0, W, TITLE_H], fill=BAR)
        d.text((PAD, TITLE_H // 2), "Windows PowerShell  -  elf-static-engine", font=self.fw, fill=C_TITLE, anchor="lm")
        shown = self.rows[-self.rows_max:]
        col = 0
        for r, segs in enumerate(shown):
            y = TITLE_H + PAD + r * LINE_H + BASE
            col = 0
            for text, color in segs:
                run, run_col = "", col
                for ch in text:
                    if ord(ch) < 0x2500 and self.width(ch) == 1:
                        if not run:
                            run_col = col
                        run += ch
                        col += 1
                        continue
                    if run:
                        d.text((PAD + run_col * self.adv, y), run, font=self.fa, fill=color, anchor="ls")
                        run = ""
                    cells = self.width(ch)
                    x = PAD + col * self.adv + (cells * self.adv - self.fw.getlength(ch)) / 2
                    d.text((x, y), ch, font=self.fw, fill=color, anchor="ls")
                    col += cells
                if run:
                    d.text((PAD + run_col * self.adv, y), run, font=self.fa, fill=color, anchor="ls")
        if cursor and shown:
            x = PAD + col * self.adv
            y = TITLE_H + PAD + (len(shown) - 1) * LINE_H
            d.rectangle([x, y + 2, x + self.adv - 1, y + LINE_H - 2], fill=FG)
        return img

    def snap(self, ms: int, cursor: bool = True) -> None:
        self.frames.append(self.render(cursor))
        self.durations.append(ms)

    def note(self, text: str) -> None:
        self.rows.append([(text, C_NOTE)])

    def type_command(self, shown: str, step: int = 3, ms: int = 55) -> None:
        self.rows.append([(PROMPT, C_PROMPT), ("", C_CMD)])
        self.snap(500)
        for i in range(step, len(shown) + step, step):
            self.rows[-1][1] = (shown[:i], C_CMD)
            self.snap(ms)
        self.durations[-1] = 450

    def output(self, text: str, hold_before: tuple[str, ...] = (), per_frame: int = 7,
               hold_ms: int = 4200) -> None:
        self.rows.append([("", FG)])
        self.snap(650)                       # 명령이 도는 동안
        self.rows.pop()
        pending = 0
        for line in text.rstrip("\n").split("\n"):
            if pending and line.startswith(hold_before) and hold_before:
                self.snap(hold_ms, cursor=False)
                pending = 0
            for piece in self.wrap(line):
                self.rows.append([(piece, FG)])
                pending += 1
                if pending % per_frame == 0:
                    self.snap(110, cursor=False)
        self.rows.append([(PROMPT, C_PROMPT)])
        self.snap(hold_ms)

    def clear(self) -> None:
        self.type_command("cls", step=1, ms=90)
        self.rows = []

    def save(self, path: Path, keyframes: Path | None) -> None:
        fullest = max(self.frames, key=lambda f: len(f.getcolors(1 << 24)))   # 글자가 가장 많은 장면
        palette = fullest.quantize(colors=48, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
        frames = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in self.frames]
        path.parent.mkdir(parents=True, exist_ok=True)
        frames[0].save(path, save_all=True, append_images=frames[1:], duration=self.durations,
                       loop=0, optimize=True, disposal=1)
        if keyframes:
            keyframes.mkdir(parents=True, exist_ok=True)
            for i, (f, ms) in enumerate(zip(self.frames, self.durations)):
                if ms >= 4000:
                    f.save(keyframes / f"key_{i:03d}.png")


def run(args: list[str]) -> str:
    """엔진 명령을 실제로 실행하고 화면에 나올 글자를 그대로 돌려준다."""
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    res = subprocess.run([sys.executable, "-m", "elf_engine", *args], cwd=ROOT, env=env,
                         capture_output=True, text=True, encoding="utf-8")
    return res.stdout + res.stderr


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", help="학습한 모델 폴더. 없으면 모델 없이 찍는다")
    ap.add_argument("--target", default=r"C:\Program Files\WSL\tools\init",
                    help="분석해 보일 리눅스 실행 파일(기본: WSL 에 들어 있는 init)")
    ap.add_argument("--out", type=Path, default=ROOT / "docs" / "usage.gif")
    ap.add_argument("--keyframes", type=Path, help="오래 멈추는 장면을 PNG로도 저장할 폴더")
    ap.add_argument("--ascii-font", type=Path, default=Path(r"C:\Windows\Fonts\consola.ttf"))
    ap.add_argument("--wide-font", type=Path, default=Path(r"C:\Windows\Fonts\malgun.ttf"))
    a = ap.parse_args()
    extra = ["--model", a.model] if a.model else []
    shown_extra = " --model " + a.model.replace("/", "\\") if a.model else ""
    shown_target = f'"{a.target}"' if " " in a.target else a.target
    t = Term(a.ascii_font, a.wide_font)

    t.note("# 1. 무엇을 할 수 있나")
    t.type_command("python -m elf_engine --help")
    t.output(run(["--help"]), hold_ms=4000)

    t.clear()
    t.note("# 2. 리눅스 실행 파일 하나를 분석하고 근거 보기" + ("" if a.model else " (모델 없이: 증거만)"))
    t.type_command(f"python -m elf_engine scan {shown_target}{shown_extra}")
    t.output(run(["scan", a.target, *extra]), hold_before=("## 설명 점검", "## 구조 이상", "## 한계"), hold_ms=5500)

    t.clear()
    t.note("# 3. ELF 가 아닌 파일에는 점수를 내지 않는다")
    t.type_command(f"python -m elf_engine scan pyproject.toml{shown_extra}")
    t.output(run(["scan", "pyproject.toml", *extra]), hold_ms=5000)

    t.save(a.out, a.keyframes)
    print(f"frames={len(t.frames)} seconds={sum(t.durations) / 1000:.1f} "
          f"size={a.out.stat().st_size / 1024:.0f}KB -> {a.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
