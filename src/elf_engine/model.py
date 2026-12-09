"""LightGBM 학습·불러오기·설명(TreeSHAP)·설명 점검."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve
from sklearn.model_selection import GroupKFold, GroupShuffleSplit

from .features import FEATURE_NAMES, group_of

# env 묶음 말고도 "무엇을 하는가"가 아니라 "어떤 종류의 파일이고 어떻게 링크했는가"를 말하는 특징.
# 리눅스 악성코드 수집본은 정적 링크 실행 파일이, 정상 수집본은 배포판의 PIE 실행 파일과 공유
# 라이브러리가 많아서 이것만으로 갈릴 수 있다. 이 목록은 그 추정으로 고른 것이고 라벨 붙은 ELF
# 데이터로 확인한 것은 아니다. 직접 표시만 뺀 것이라 "가져오는 함수 수가 0" 같은 간접 단서는 남는다.
PROVENANCE_FEATURES: tuple[str, ...] = (
    "gen.is_exec", "gen.is_dyn", "gen.is_pie", "gen.is_static", "gen.has_interp", "gen.is_go",
    "sec.has_dynamic", "imp.n_exports",
)
# 변형 이름 -> (학습에서 빼는 묶음, 학습에서 빼는 개별 특징)
VARIANTS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "robust": (("env",), PROVENANCE_FEATURES),
    "full": ((), ()),
}
DEFAULT_VARIANT = "robust"
N_FOLDS = 5
PARAMS = {
    "objective": "binary", "metric": "auc", "learning_rate": 0.05, "num_leaves": 63,
    "min_data_in_leaf": 20, "feature_fraction": 0.5, "bagging_fraction": 0.8, "bagging_freq": 1,
    "lambda_l2": 1.0, "verbose": -1, "seed": 42, "num_threads": 8, "deterministic": True,
    "force_col_wise": True,
}


def _metrics(y: np.ndarray, s: np.ndarray, thr_mal: float, thr_ben: float) -> dict:
    fpr, tpr, _ = roc_curve(y, s)
    pred = s >= thr_mal
    return {
        "n": int(len(y)), "n_malicious": int(y.sum()),
        "auroc": float(roc_auc_score(y, s)), "auprc": float(average_precision_score(y, s)),
        "tpr_at_fpr_1pct": float(tpr[fpr <= 0.01].max(initial=0.0)),
        "at_threshold": {
            "tpr": float(pred[y == 1].mean()), "fpr": float(pred[y == 0].mean()),
            "uncertain_frac": float(((s < thr_mal) & (s > thr_ben)).mean()),
            "benign_called_frac_of_malicious": float((s[y == 1] <= thr_ben).mean()),
        },
    }


def train(features_path: Path, out_dir: Path, era_ids_path: Path | None = None) -> dict:
    z = np.load(features_path, allow_pickle=False)
    X, y, split, group, ids = z["X"], z["y"].astype(np.int32), z["split"], z["group"], z["sample_id"]
    names = json.loads(str(z["names"]))
    if names != FEATURE_NAMES:
        raise SystemExit("특징 파일의 이름 목록이 현재 코드와 다르다. 특징을 다시 추출해야 한다.")
    tr, va = split == "train", split == "val"
    if (split == "test").any():
        raise SystemExit("특징 파일에 test 분할이 들어 있다. 이 학습은 train/val 만 쓴다.")
    inner = GroupShuffleSplit(n_splits=1, test_size=0.1, random_state=42)
    tr_idx = np.flatnonzero(tr)
    fit_rel, stop_rel = next(inner.split(tr_idx, y[tr_idx], group[tr_idx]))
    fit_idx, stop_idx = tr_idx[fit_rel], tr_idx[stop_rel]
    era = set(era_ids_path.read_text(encoding="utf-8").split()) if era_ids_path else set()
    va_era = va & np.isin(ids, list(era)) if era else None

    out_dir.mkdir(parents=True, exist_ok=False)
    meta: dict = {
        "created": time.strftime("%Y-%m-%dT%H:%M:%S"), "feature_names": names,
        "features_file": str(features_path), "params": PARAMS, "default_variant": DEFAULT_VARIANT,
        "n_fit": int(len(fit_idx)), "n_early_stop": int(len(stop_idx)), "n_val": int(va.sum()),
        "median_benign": np.median(X[tr & (y == 0)], axis=0).astype(float).tolist(),
        "median_malicious": np.median(X[tr & (y == 1)], axis=0).astype(float).tolist(),
        "variants": {},
    }
    for variant, (ex_groups, ex_feats) in VARIANTS.items():
        used = [i for i, n in enumerate(names) if group_of(n) not in ex_groups and n not in ex_feats]
        used_names = [names[i] for i in used]
        # 1) 나무 수: train 의 90%로 학습하고 나머지 10%로 조기 종료
        dfit = lgb.Dataset(X[np.ix_(fit_idx, used)], y[fit_idx], feature_name=used_names)
        dstop = lgb.Dataset(X[np.ix_(stop_idx, used)], y[stop_idx], reference=dfit)
        rounds = int(lgb.train(PARAMS, dfit, num_boost_round=2000, valid_sets=[dstop],
                               callbacks=[lgb.early_stopping(50, verbose=False)]).best_iteration)
        # 2) 문턱: train 안에서 묶음 단위 5겹 교차 예측으로 정한다(val 은 쓰지 않는다)
        oof = np.zeros(len(tr_idx))
        for a, b in GroupKFold(n_splits=N_FOLDS).split(tr_idx, y[tr_idx], group[tr_idx]):
            fold = lgb.train(PARAMS, lgb.Dataset(X[np.ix_(tr_idx[a], used)], y[tr_idx[a]]), num_boost_round=rounds)
            oof[b] = fold.predict(X[np.ix_(tr_idx[b], used)])
        y_tr = y[tr_idx]
        thr_mal = float(np.quantile(oof[y_tr == 0], 0.99))   # 정상의 1%만 넘는 점수
        thr_ben = min(float(np.quantile(oof[y_tr == 1], 0.01)), thr_mal)   # 악성의 1%만 못 넘는 점수
        # 3) 최종 모델: train 전체로 같은 나무 수만큼 학습
        booster = lgb.train(PARAMS, lgb.Dataset(X[np.ix_(tr_idx, used)], y_tr, feature_name=used_names),
                            num_boost_round=rounds)
        s_val = booster.predict(X[np.ix_(np.flatnonzero(va), used)])
        info = {
            "excluded_groups": list(ex_groups), "excluded_features": list(ex_feats),
            "n_features": len(used), "used_index": used, "best_iteration": rounds,
            "threshold_malicious": thr_mal, "threshold_benign": thr_ben,
            "threshold_source": f"train {N_FOLDS}겹 교차 예측(group 열 묶음 단위)",
            "oof_auroc": float(roc_auc_score(y_tr, oof)),
            "val": _metrics(y[va], s_val, thr_mal, thr_ben),
        }
        if va_era is not None and va_era.sum() > 50 and len(set(y[va_era])) == 2:
            s_era = booster.predict(X[np.ix_(np.flatnonzero(va_era), used)])
            info["val_era_matched"] = _metrics(y[va_era], s_era, thr_mal, thr_ben)
        gain = booster.feature_importance(importance_type="gain")
        by_group: dict[str, float] = {}
        for n, g in zip(used_names, gain):
            by_group[group_of(n)] = by_group.get(group_of(n), 0.0) + float(g)
        total = sum(by_group.values()) or 1.0
        info["gain_share_by_group"] = {k: round(v / total, 4) for k, v in sorted(by_group.items(), key=lambda kv: -kv[1])}
        top = np.argsort(-gain)[:15]
        info["top_features_by_gain"] = [used_names[i] for i in top]
        # LightGBM 이 직접 파일을 쓰면 Windows 에서 한글이 든 경로를 열지 못한다. 글로 받아 파이썬이 쓴다.
        (out_dir / f"model_{variant}.txt").write_text(booster.model_to_string(), encoding="utf-8", newline="\n")
        meta["variants"][variant] = info
    (out_dir / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    return meta


@dataclass
class Engine:
    booster: lgb.Booster
    variant: str
    used: np.ndarray
    names: list[str]            # 모델이 쓰는 특징 이름(used 순서)
    thr_mal: float
    thr_ben: float
    med_ben: np.ndarray
    med_mal: np.ndarray
    active: np.ndarray          # 트리에서 실제로 쓰인 특징(used 기준 위치)

    @classmethod
    def load(cls, model_dir: Path, variant: str | None = None) -> "Engine":
        meta = json.loads((model_dir / "meta.json").read_text(encoding="utf-8"))
        if meta["feature_names"] != FEATURE_NAMES:
            raise SystemExit("모델이 학습된 특징 목록이 현재 코드와 다르다. 다시 학습해야 한다.")
        variant = variant or meta["default_variant"]
        info = meta["variants"][variant]
        booster = lgb.Booster(model_str=(model_dir / f"model_{variant}.txt").read_text(encoding="utf-8"))
        used = np.asarray(info["used_index"])
        return cls(
            booster=booster, variant=variant, used=used, names=[FEATURE_NAMES[i] for i in used],
            thr_mal=info["threshold_malicious"], thr_ben=info["threshold_benign"],
            med_ben=np.asarray(meta["median_benign"], dtype=np.float32)[used],
            med_mal=np.asarray(meta["median_malicious"], dtype=np.float32)[used],
            active=np.flatnonzero(booster.feature_importance(importance_type="split") > 0),
        )

    def score(self, vector: np.ndarray) -> float:
        return float(self.booster.predict(vector[self.used].reshape(1, -1))[0])

    def label(self, score: float) -> str:
        if score >= self.thr_mal:
            return "악성 의심"
        if score <= self.thr_ben:
            return "정상 추정"
        return "불확실"

    def contributions(self, vector: np.ndarray) -> tuple[np.ndarray, float]:
        """TreeSHAP 기여도(로그 오즈 단위)와 기준값. LightGBM 내장 계산을 쓴다."""
        c = self.booster.predict(vector[self.used].reshape(1, -1), pred_contrib=True)[0]
        return c[:-1], float(c[-1])

    def explanation_check(self, vector: np.ndarray, contrib: np.ndarray, k: int = 10,
                          repeats: int = 20, seed: int = 0) -> dict:
        """설명이 실제로 점수를 움직이는지 본다.

        판정 쪽으로 가장 크게 기여한 특징 k개를 반대 부류의 중앙값으로 바꿨을 때 점수가
        판정 반대쪽으로 움직이는 폭을, 무작위 특징 k개를 바꿨을 때(repeats 회)와 견준다.
        특징 공간에서의 점검이므로 실제 파일을 고친 것과는 다르다.
        """
        x = vector[self.used].astype(np.float32)
        s0 = float(self.booster.predict(x.reshape(1, -1))[0])
        direction = 1.0 if s0 >= 0.5 else -1.0
        order = np.argsort(-direction * contrib)
        top = np.asarray([i for i in order[:k] if direction * contrib[i] > 0], dtype=np.int64)
        ref = self.med_ben if direction > 0 else self.med_mal
        pool = np.setdiff1d(self.active, top)
        if len(top) == 0 or len(pool) < len(top):
            return {"k": int(len(top)), "status": "점검 불가", "reason": "판정 쪽으로 기여한 특징이 없거나 비교할 특징이 부족하다"}
        rng = np.random.default_rng(seed)
        batch = np.repeat(x.reshape(1, -1), repeats + 1, axis=0)
        batch[0, top] = ref[top]
        for r in range(repeats):
            idx = rng.choice(pool, size=len(top), replace=False)
            batch[r + 1, idx] = ref[idx]
        s = self.booster.predict(batch)
        move_top = direction * (s0 - float(s[0]))
        move_rand = direction * (s0 - s[1:])
        ge = float((move_rand >= move_top).mean())
        supported = move_top > 0 and ge <= 0.05
        return {
            "k": int(len(top)), "repeats": repeats, "replaced_with": "정상 중앙값" if direction > 0 else "악성 중앙값",
            "score_before": s0, "score_after_top": float(s[0]),
            "score_after_random_mean": float(s[1:].mean()),
            "move_top": move_top, "move_random_mean": float(move_rand.mean()),
            "move_random_max": float(move_rand.max()), "random_ge_top_frac": ge,
            "status": "설명이 점수 변화를 뒷받침함" if supported else "설명이 점수 변화를 뒷받침하지 못함",
        }
