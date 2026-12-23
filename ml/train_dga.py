"""Offline Random Forest trainer for DGA lexical detection (strictly no fabricated data).

Expected input files (place locally; never commit large datasets):
  - Benign domains: data/dga/tranco_top.csv (rank,domain CSV or one domain per line)
  - DGA domains:    data/dga/dga_domains.txt (one domain per line, or CSV with domain column)

If either dataset file is missing, this script prints exact placement instructions and
exits with status code 2 without fabricating data or overwriting any model artifact.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from app.features.extractors import DGA_ML_FEATURE_NAMES, extract_dga_ml_features

DEFAULT_BENIGN_PATH = Path("data/dga/tranco_top.csv")
DEFAULT_DGA_PATH = Path("data/dga/dga_domains.txt")
DEFAULT_MODEL_OUT = Path("ml/models/dga_rf.joblib")
DEFAULT_METRICS_OUT = Path("ml/models/dga_metrics.json")
DEFAULT_VALIDATION_DOC = Path("docs/validation.md")


def _print_missing_instructions(benign_path: Path, dga_path: Path) -> None:
    print(
        "[train_dga] Missing required public domain dataset files. No data was fabricated.",
        file=sys.stderr,
    )
    print(f"  - Benign list expected at: {benign_path}", file=sys.stderr)
    print(f"  - DGA list expected at:    {dga_path}", file=sys.stderr)
    print(
        "\nDownload instructions (offline preparation — UMBRA never downloads at runtime):\n"
        "  1. Tranco benign top domains list:\n"
        "     https://tranco-list.eu/ (CSV 'rank,domain' -> data/dga/tranco_top.csv)\n"
        "  2. Public DGA domain list (e.g., Bambenek DGA feed archive or Netlab OpenData DGA,\n"
        "     or labelled DGArchive / Kaggle DGA corpus). Extract one domain per line into\n"
        "     data/dga/dga_domains.txt (plain text, '#' comment lines allowed).\n"
        "  3. Re-run:\n"
        "     .venv\\Scripts\\python.exe -m ml.train_dga --seed 42\n"
        "  4. Enable in .env:\n"
        "     DGA_ML_ENABLED=true\n"
        "     DGA_MODEL_PATH=./ml/models/dga_rf.joblib\n",
        file=sys.stderr,
    )


def _load_domains(path: Path, *, max_rows: int) -> list[str]:
    domains: list[str] = []
    if path.suffix.lower() == ".csv":
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            reader = csv.reader(fh)
            for row in reader:
                if not row:
                    continue
                first = row[0].strip()
                if not first or first.startswith("#"):
                    continue
                # Handle Tranco "rank,domain" format or single-column "domain" format
                candidate = row[1].strip() if len(row) >= 2 and first.isdigit() else first
                candidate = candidate.lower().strip(".")
                if candidate and "." in candidate and candidate != "domain":
                    domains.append(candidate)
                if len(domains) >= max_rows:
                    break
    else:
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                # Support comma/whitespace delimited feeds by grabbing first field with a dot
                token = line.split(",")[0].split()[0].lower().strip(".")
                if token and "." in token:
                    domains.append(token)
                if len(domains) >= max_rows:
                    break
    return domains


def _write_validation_doc(doc_path: Path, metrics: dict[str, Any]) -> None:
    cm = metrics["confusion_matrix"]
    doc = f"""# UMBRA Validation Report

Generated automatically by `ml/train_dga.py` on `{metrics['generated_at']}`.

> **Honesty notice:** Synthetic test results do **not** imply real-world detection accuracy.

## 1. Results on SYNTHETIC Traffic

End-to-end synthetic scenario verification is executed by `backend/tests/e2e/test_m4_end_to_end.py`
across the 12 labelled `SYNTHETIC` PCAPs produced by `scripts/gen_traffic.py` (file-only, zero
network sends). Run `python scripts/dev.py test backend/tests/e2e/test_m4_end_to_end.py` to
re-verify all six detectors (`ddos`, `scanning`, `beaconing`, `dga_dns`, `exfiltration`,
`encrypted_malware`) plus benign negative controls (`benign_background`, `benign_periodic`).

## 2. ML Metrics on Held-Out Public Data (`ml/train_dga.py`)

- **Model:** `RandomForestClassifier` (`n_estimators={metrics['n_estimators']}`,
  `max_depth={metrics['max_depth']}`, `random_state={metrics['seed']}`)
- **Features ({len(DGA_ML_FEATURE_NAMES)}):** `{', '.join(DGA_ML_FEATURE_NAMES)}`
- **Benign Source:** `{metrics['benign_path']}` ({metrics['benign_count']:,} domains loaded)
- **DGA Source:** `{metrics['dga_path']}` ({metrics['dga_count']:,} domains loaded)
- **Split:** {metrics['train_size']:,} train / {metrics['test_size']:,} held-out test
  (stratified, seed `{metrics['seed']}`)
- **Artifact:** `{metrics['model_path']}`

| Metric | Held-Out Test Value |
|---|---:|
| Accuracy | {metrics['accuracy']:.4f} |
| Precision (DGA=1) | {metrics['precision']:.4f} |
| Recall (DGA=1) | {metrics['recall']:.4f} |
| F1 Score (DGA=1) | {metrics['f1']:.4f} |
| ROC-AUC | {metrics['roc_auc']:.4f} |

**Confusion Matrix (rows = true `[benign, dga]`, cols = pred `[benign, dga]`):**

| | Pred Benign (0) | Pred DGA (1) |
|---|---:|---:|
| **True Benign (0)** | {cm[0][0]:,} | {cm[0][1]:,} |
| **True DGA (1)** | {cm[1][0]:,} | {cm[1][1]:,} |

## 3. Real-Capture Observations

No `REAL_CAPTURE` PCAP was automatically replayed by `ml/train_dga.py`. To record real-capture
validation observations, place a licensed capture (e.g., CTU-13, MAWI, CIC-IDS2017) in
`data/samples/` or upload it via the Analysis Workspace labelled `REAL_CAPTURE`, then record
alerts fired and likely false positives here.
"""
    doc_path.parent.mkdir(parents=True, exist_ok=True)
    doc_path.write_text(doc, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Train DGA Random Forest classifier on local public domain lists."
    )
    parser.add_argument("--benign", type=Path, default=DEFAULT_BENIGN_PATH)
    parser.add_argument("--dga", type=Path, default=DEFAULT_DGA_PATH)
    parser.add_argument("--model-out", type=Path, default=DEFAULT_MODEL_OUT)
    parser.add_argument("--metrics-out", type=Path, default=DEFAULT_METRICS_OUT)
    parser.add_argument("--validation-doc", type=Path, default=DEFAULT_VALIDATION_DOC)
    parser.add_argument("--max-per-class", type=int, default=20_000)
    parser.add_argument("--n-estimators", type=int, default=100)
    parser.add_argument("--max-depth", type=int, default=14)
    parser.add_argument("--test-size", type=float, default=0.25)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    if not args.benign.is_file() or not args.dga.is_file():
        _print_missing_instructions(args.benign, args.dga)
        return 2

    benign_domains = _load_domains(args.benign, max_rows=args.max_per_class)
    dga_domains = _load_domains(args.dga, max_rows=args.max_per_class)
    if len(benign_domains) < 20 or len(dga_domains) < 20:
        print(
            f"[train_dga] Insufficient domains loaded (benign={len(benign_domains)}, "
            f"dga={len(dga_domains)}). Need at least 20 per class.",
            file=sys.stderr,
        )
        return 2

    x_list = [extract_dga_ml_features(d) for d in benign_domains] + [
        extract_dga_ml_features(d) for d in dga_domains
    ]
    y_list = [0] * len(benign_domains) + [1] * len(dga_domains)

    x_arr = np.asarray(x_list, dtype=np.float64)
    y_arr = np.asarray(y_list, dtype=np.int64)

    x_train, x_test, y_train, y_test = train_test_split(
        x_arr,
        y_arr,
        test_size=args.test_size,
        random_state=args.seed,
        stratify=y_arr,
    )

    clf = RandomForestClassifier(
        n_estimators=args.n_estimators,
        max_depth=args.max_depth,
        random_state=args.seed,
        n_jobs=-1,
    )
    clf.fit(x_train, y_train)

    y_pred = clf.predict(x_test)
    y_proba = clf.predict_proba(x_test)[:, 1]
    cm = confusion_matrix(y_test, y_pred).tolist()

    metrics: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": args.seed,
        "n_estimators": args.n_estimators,
        "max_depth": args.max_depth,
        "benign_path": str(args.benign),
        "dga_path": str(args.dga),
        "benign_count": len(benign_domains),
        "dga_count": len(dga_domains),
        "train_size": int(len(y_train)),
        "test_size": int(len(y_test)),
        "feature_names": list(DGA_ML_FEATURE_NAMES),
        "model_path": str(args.model_out),
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision": float(precision_score(y_test, y_pred, zero_division=0)),
        "recall": float(recall_score(y_test, y_pred, zero_division=0)),
        "f1": float(f1_score(y_test, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_test, y_proba)),
        "confusion_matrix": cm,
    }

    args.model_out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": clf,
            "feature_names": list(DGA_ML_FEATURE_NAMES),
            "metadata": metrics,
        },
        args.model_out,
    )
    args.metrics_out.parent.mkdir(parents=True, exist_ok=True)
    args.metrics_out.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    _write_validation_doc(args.validation_doc, metrics)

    print(
        f"[train_dga] Saved model -> {args.model_out} | "
        f"acc={metrics['accuracy']:.4f} f1={metrics['f1']:.4f} auc={metrics['roc_auc']:.4f}"
    )
    print(f"[train_dga] Wrote validation report -> {args.validation_doc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
