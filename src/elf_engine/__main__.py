"""명령줄 진입점:  python -m elf_engine {extract,train,scan} ..."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="elf_engine", description="ELF 정적 특징 기반 리눅스 악성코드 탐지·설명 엔진")
    sub = ap.add_subparsers(dest="cmd", required=True)

    ex = sub.add_parser("extract", help="분할 목록에서 표본을 뽑아 특징 행렬을 만든다")
    ex.add_argument("--manifest", type=Path, required=True, help="sample_id,label,group,split 열이 있는 CSV")
    ex.add_argument("--samples-dir", type=Path, required=True)
    ex.add_argument("--out", type=Path, required=True)
    ex.add_argument("--n-train", type=int, default=16000)
    ex.add_argument("--n-val", type=int, default=4000)
    ex.add_argument("--workers", type=int, default=8)
    ex.add_argument("--seed", type=int, default=42)

    tr = sub.add_parser("train", help="특징 행렬로 모델을 학습하고 val 지표를 적는다")
    tr.add_argument("--features", type=Path, required=True)
    tr.add_argument("--out", type=Path, required=True, help="새로 만들 모델 폴더")
    tr.add_argument("--era-ids", type=Path, help="시대 맞춤 부분집합의 sample_id 목록(선택)")

    sc = sub.add_parser("scan", help="파일 하나를 분석해 보고서를 낸다")
    sc.add_argument("file", type=Path)
    sc.add_argument("--model", type=Path, help="학습된 모델 폴더. 없으면 점수 없이 증거만 보고한다")
    sc.add_argument("--variant", choices=("robust", "full"))
    sc.add_argument("--json", type=Path, help="구조화 보고서를 쓸 경로")
    sc.add_argument("--out", type=Path, help="글 보고서를 쓸 경로(UTF-8)")

    args = ap.parse_args(argv)
    if args.cmd == "extract":
        from .dataset import extract
        summary = extract(args.manifest, args.samples_dir, args.out, args.n_train, args.n_val,
                          args.workers, args.seed)
        print(json.dumps(summary, ensure_ascii=False, indent=1))
    elif args.cmd == "train":
        from .model import train
        meta = train(args.features, args.out, args.era_ids)
        for name, v in meta["variants"].items():
            print(f"{name}: 특징 {v['n_features']}개, 나무 {v['best_iteration']}그루, "
                  f"문턱 {v['threshold_benign']:.3f}/{v['threshold_malicious']:.3f}")
            for key in ("val", "val_era_matched"):
                if key in v:
                    m, a = v[key], v[key]["at_threshold"]
                    print(f"  {key}: n={m['n']} AUROC={m['auroc']:.4f} AUPRC={m['auprc']:.4f} "
                          f"TPR@FPR1%={m['tpr_at_fpr_1pct']:.3f} | 문턱에서 TPR={a['tpr']:.3f} FPR={a['fpr']:.3f} "
                          f"불확실={a['uncertain_frac']:.3f}")
            print(f"  기여 큰 특징: {', '.join(v['top_features_by_gain'][:8])}")
        print(f"자세한 값: {args.out / 'meta.json'}")
    else:
        from .report import build, render
        engine = None
        if args.model:
            from .model import Engine
            engine = Engine.load(args.model, args.variant)
        rep = build(args.file, engine)
        text = render(rep)
        if args.json:
            args.json.write_text(json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")
        if args.out:
            args.out.write_text(text, encoding="utf-8")
        else:
            sys.stdout.reconfigure(errors="replace")
            print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
