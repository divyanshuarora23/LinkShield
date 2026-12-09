"""Stream PhreshPhish URL/label columns and evaluate LinkShield offline."""
import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.engine import InvalidURL, analyze


DATASET_ID = "phreshphish/phreshphish"


def normalize_label(value):
    value = str(value).strip().lower()
    if value in ("1", "phish", "phishing", "malicious"):
        return 1
    if value in ("0", "benign", "legitimate", "legit"):
        return 0
    raise ValueError(f"Unrecognized PhreshPhish label: {value!r}")


def evaluate(split="test", limit=1000, seed=2026):
    try:
        from datasets import load_dataset
        from huggingface_hub import HfApi
    except ImportError as error:
        raise RuntimeError("Install optional evaluation dependencies: pip install -r backend/requirements-evaluation.txt") from error

    revision = HfApi().dataset_info(DATASET_ID, revision="main").sha
    rows = load_dataset(
        DATASET_ID,
        split=split,
        revision=revision,
        streaming=True,
        columns=["url", "label"],
    )
    if limit:
        rows = rows.shuffle(seed=seed, buffer_size=max(limit, min(limit * 10, 10_000))).take(limit)

    counters = {name: {"tp": 0, "tn": 0, "fp": 0, "fn": 0, "seconds": 0.0}
                for name in ("simple_rules", "lexical_only", "multi_signal")}
    invalid = 0
    processed = 0
    for row in rows:
        label = normalize_label(row["label"])
        url = row["url"]
        start = time.perf_counter()
        try:
            report = analyze(url)
        except InvalidURL:
            invalid += 1
            continue
        elapsed = time.perf_counter() - start
        processed += 1
        ids = {finding["id"] for finding in report["findings"]}
        predictions = {
            "simple_rules": bool(ids & {"D01", "S01", "P03"}),
            "lexical_only": sum(report["breakdown"][key] for key in ("domain", "structure", "patterns")) >= 25,
            "multi_signal": report["risk_score"] >= 25,
        }
        for name, prediction in predictions.items():
            result = counters[name]
            result["seconds"] += elapsed
            key = "tp" if prediction and label else "fp" if prediction else "fn" if label else "tn"
            result[key] += 1

    def ratio(numerator, denominator):
        return numerator / denominator if denominator else None

    results = {}
    for name, counts in counters.items():
        tp, tn, fp, fn = (counts[key] for key in ("tp", "tn", "fp", "fn"))
        n = tp + tn + fp + fn
        results[name] = {
            "confusion": {key: counts[key] for key in ("tp", "tn", "fp", "fn")},
            "support": {"valid": n, "malicious": tp + fn, "benign": tn + fp},
            "precision": ratio(tp, tp + fp),
            "recall": ratio(tp, tp + fn),
            "f1": ratio(2 * tp, 2 * tp + fp + fn),
            "accuracy": ratio(tp + tn, n),
            "false_positive_rate": ratio(fp, fp + tn),
            "shared_extraction_latency_ms_per_url": ratio(counts["seconds"] * 1000, n),
        }

    return {
        "dataset": DATASET_ID,
        "revision": revision,
        "split": split,
        "limit": limit or "all",
        "seed": seed,
        "processed_valid_urls": processed,
        "invalid_urls_skipped": invalid,
        "results": results,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "note": "URL and label columns only; no target URLs are opened or resolved. A limited shuffled sample is exploratory, not a benchmark result. Full evaluation reads the complete split over the network. Dataset is CC BY 4.0 for anti-phishing research only.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=("train", "test"), default="test")
    parser.add_argument("--limit", type=int, default=1000, help="Shuffled sample size; use 0 to evaluate the full split")
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--output", type=Path, help="Optional local JSON report path")
    args = parser.parse_args()
    if args.limit < 0:
        parser.error("--limit must be zero or a positive integer")
    report = evaluate(args.split, args.limit, args.seed)
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError) as error:
        print(f"PhreshPhish evaluation failed: {error}", file=sys.stderr)
        raise SystemExit(2)
