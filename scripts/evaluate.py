"""Evaluate local URL heuristics on a labelled CSV and emit reproducible metrics."""
import argparse
import csv
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.engine import InvalidURL, analyze


BASELINES = ("simple_rules", "lexical_only", "multi_signal")


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def evaluate(path):
    rows = []
    with path.open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        if not reader.fieldnames or not {"url", "label"}.issubset(reader.fieldnames):
            raise ValueError("CSV must contain url,label columns")
        for line, row in enumerate(reader, start=2):
            url = (row.get("url") or "").strip()
            label = (row.get("label") or "").strip()
            if not url:
                raise ValueError(f"Missing URL at CSV row {line}")
            if label not in ("0", "1"):
                raise ValueError(f"Label at CSV row {line} must be 0 or 1")
            rows.append((url, int(label)))

    # Conflicting labels make the benchmark ambiguous; exact duplicates with
    # the same label count once and are disclosed in the output.
    label_by_url = {}
    unique = []
    duplicates = 0
    for url, label in rows:
        if url in label_by_url:
            if label_by_url[url] != label:
                raise ValueError("Conflicting labels found for a duplicate URL")
            duplicates += 1
            continue
        label_by_url[url] = label
        unique.append((url, label))

    counters = {name: {"tp": 0, "tn": 0, "fp": 0, "fn": 0, "seconds": 0.0}
                for name in BASELINES}
    invalid = 0
    valid_labels = []
    for url, label in unique:
        start = time.perf_counter()
        try:
            report = analyze(url)
        except InvalidURL:
            invalid += 1
            continue
        elapsed = time.perf_counter() - start
        valid_labels.append(label)
        ids = {finding["id"] for finding in report["findings"]}
        predictions = {
            "simple_rules": bool(ids & {"D01", "S01", "P03"}),
            "lexical_only": sum(report["breakdown"][k] for k in ("domain", "structure", "patterns")) >= 25,
            "multi_signal": report["risk_score"] >= 25,
        }
        for name, prediction in predictions.items():
            result = counters[name]
            result["seconds"] += elapsed
            key = "tp" if prediction and label else "fp" if prediction else "fn" if label else "tn"
            result[key] += 1

    def ratio(a, b):
        return a / b if b else None

    result = {}
    for name, counts in counters.items():
        tp, tn, fp, fn = (counts[k] for k in ("tp", "tn", "fp", "fn"))
        n = tp + tn + fp + fn
        result[name] = {
            "confusion": {k: counts[k] for k in ("tp", "tn", "fp", "fn")},
            "support": {"valid": n, "malicious": tp + fn, "benign": tn + fp},
            "precision": ratio(tp, tp + fp),
            "recall": ratio(tp, tp + fn),
            "f1": ratio(2 * tp, 2 * tp + fp + fn),
            "accuracy": ratio(tp + tn, n),
            "false_positive_rate": ratio(fp, fp + tn),
            "shared_extraction_latency_ms_per_url": ratio(counts["seconds"] * 1000, n),
        }
    return {
        "input_rows": len(rows),
        "evaluated_unique_valid_urls": len(valid_labels),
        "duplicate_rows_skipped": duplicates,
        "invalid_urls_skipped": invalid,
        "class_counts_evaluated": {"malicious": sum(valid_labels), "benign": len(valid_labels) - sum(valid_labels)},
        "results": result,
        "note": "Heuristic benchmark only; no reputation sources. Latency is shared feature extraction, not isolated baseline runtime. This is not a probability calibration.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path, help="Labelled CSV with url,label columns")
    parser.add_argument("--dataset-name", default="unspecified")
    parser.add_argument("--source", default="unspecified", help="Dataset origin and retrieval URL/reference")
    parser.add_argument("--collected-at", default="unspecified", help="Dataset or label snapshot date")
    parser.add_argument("--license", default="unspecified", dest="license_name")
    parser.add_argument("--task", default="unspecified", help="For example phishing or malware URL detection")
    parser.add_argument("--output", type=Path, help="Optional path for the JSON report")
    args = parser.parse_args()
    path = args.csv.resolve()
    report = evaluate(path)
    report["dataset"] = {
        "name": args.dataset_name,
        "source": args.source,
        "collected_at": args.collected_at,
        "license": args.license_name,
        "task": args.task,
        "sha256": file_sha256(path),
    }
    report["evaluated_at"] = datetime.now(timezone.utc).isoformat()
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        print(f"Evaluation failed: {error}", file=sys.stderr)
        raise SystemExit(2)
