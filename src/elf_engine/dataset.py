"""분할 목록에서 표본을 뽑아 특징 행렬을 만든다.

표본 파일은 읽기 전용으로 열어 바이트만 읽는다. 실행·복사·압축 해제를 하지 않고,
파일 내용은 어디에도 다시 쓰지 않는다(숫자 특징만 저장한다).
"""
from __future__ import annotations

import csv
import json
import multiprocessing as mp
import time
from pathlib import Path

import numpy as np

from .features import FEATURE_NAMES, MAX_ANALYZE, N_FEATURES, analyze

_DIR = ""


def _init(samples_dir: str) -> None:
    global _DIR
    _DIR = samples_dir


def _work(sample_ids: list[str]) -> list[tuple[str, np.ndarray | None, str]]:
    out = []
    for sid in sample_ids:
        try:
            path = Path(_DIR) / sid
            if path.stat().st_size > MAX_ANALYZE:
                out.append((sid, None, "크기 상한 초과"))
                continue
            with open(path, "rb") as fh:
                data = fh.read()
            an = analyze(data)
            out.append((sid, an.vector, "" if an.elf_ok else an.error))
        except Exception as exc:  # noqa: BLE001
            out.append((sid, None, f"{type(exc).__name__}: {exc}"))
    return out


def sample_manifest(manifest: Path, n_train: int, n_val: int, seed: int) -> list[dict]:
    rows = list(csv.DictReader(open(manifest, newline="", encoding="utf-8")))
    rng = np.random.default_rng(seed)
    picked: list[dict] = []
    for split, n in (("train", n_train), ("val", n_val)):
        part = [r for r in rows if r["split"] == split]
        n = min(n, len(part))
        for label in ("0", "1"):
            stratum = [r for r in part if r["label"] == label]
            take = round(n * len(stratum) / len(part))
            idx = rng.choice(len(stratum), size=min(take, len(stratum)), replace=False)
            picked.extend(stratum[i] for i in sorted(idx))
    return picked


def extract(manifest: Path, samples_dir: Path, out: Path, n_train: int, n_val: int,
            workers: int, seed: int = 42, chunk: int = 32, chunk_timeout: float = 600.0) -> dict:
    if out.exists():
        raise SystemExit(f"이미 있는 파일이다: {out}")
    out.parent.mkdir(parents=True, exist_ok=True)
    rows = sample_manifest(manifest, n_train, n_val, seed)
    by_id = {r["sample_id"]: r for r in rows}
    ids = list(by_id)
    chunks = [ids[i:i + chunk] for i in range(0, len(ids), chunk)]
    vectors: dict[str, np.ndarray] = {}
    problems: list[dict] = []
    t0 = time.time()
    with mp.Pool(workers, initializer=_init, initargs=(str(samples_dir),)) as pool:
        pending = [(c, pool.apply_async(_work, (c,))) for c in chunks]
        done = 0
        for c, res in pending:
            try:
                for sid, vec, err in res.get(timeout=chunk_timeout):
                    if vec is not None:
                        vectors[sid] = vec
                    if err:
                        problems.append({"sample_id": sid, "kept": vec is not None, "error": err[:200]})
            except mp.TimeoutError:
                problems.extend({"sample_id": sid, "kept": False, "error": "시간 초과"} for sid in c)
            done += len(c)
            if done % (chunk * 50) == 0 or done == len(ids):
                print(f"  {done:,}/{len(ids):,}  {time.time() - t0:.0f}s  문제 {len(problems)}", flush=True)
        pool.terminate()
    kept = [sid for sid in ids if sid in vectors]
    X = np.stack([vectors[s] for s in kept]) if kept else np.zeros((0, N_FEATURES), dtype=np.float32)
    np.savez_compressed(
        out, X=X, y=np.asarray([int(by_id[s]["label"]) for s in kept], dtype=np.int8),
        split=np.asarray([by_id[s]["split"] for s in kept]),
        group=np.asarray([by_id[s]["group"] for s in kept]),
        sample_id=np.asarray(kept), names=np.asarray(json.dumps(FEATURE_NAMES)),
    )
    summary = {
        "requested": len(ids), "kept": len(kept), "dropped": len(ids) - len(kept),
        "elf_parse_problems_kept": sum(p["kept"] for p in problems), "seconds": round(time.time() - t0, 1),
        "manifest": str(manifest), "seed": seed, "n_features": N_FEATURES,
    }
    out.with_suffix(".problems.json").write_text(
        json.dumps({"summary": summary, "problems": problems}, ensure_ascii=False, indent=1), encoding="utf-8")
    return summary
