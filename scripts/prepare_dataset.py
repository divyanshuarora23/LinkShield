"""Create a reproducible, registrable-domain-separated dataset split."""
import argparse
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.engine import InvalidURL, parse


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def prepare(source_csv, output_dir, args):
    rows = []
    invalid_urls = 0
    with source_csv.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames or not {"url", "label"}.issubset(reader.fieldnames):
            raise ValueError("Input CSV must have url,label columns")
        for line, row in enumerate(reader, start=2):
            url = (row.get("url") or "").strip()
            label = (row.get("label") or "").strip().lower()
            label = {"benign": "0", "phish": "1", "phishing": "1", "malicious": "1"}.get(label, label)
            if not url or label not in ("0", "1"):
                raise ValueError(f"CSV row {line} needs a URL and label 0/1, benign, or phish")
            try:
                _, host, _, _, _, registrable_domain, _ = parse(url)
            except InvalidURL:
                invalid_urls += 1
                continue
            group = registrable_domain or host
            rows.append((url, label, group))

    unique = {}
    for url, label, group in rows:
        if url in unique and unique[url][0] != label:
            raise ValueError("Conflicting labels found for a duplicate URL")
        unique.setdefault(url, (label, group))

    groups = defaultdict(list)
    for url, (label, group) in unique.items():
        groups[group].append((url, label))

    # Stable hash assignment avoids dependence on CSV ordering and keeps every
    # URL from a registrable domain in a single partition.
    threshold = int(args.test_fraction * 10_000)
    train, test = [], []
    train_groups, test_groups = set(), set()
    for group, samples in groups.items():
        digest = hashlib.sha256(f"{args.seed}:{group}".encode("utf-8")).hexdigest()
        destination = test if int(digest[:8], 16) % 10_000 < threshold else train
        (test_groups if destination is test else train_groups).add(group)
        destination.extend((url, label) for url, label in samples)
    if not train or not test:
        raise ValueError("Split produced an empty partition; adjust --test-fraction or the input data")

    output_dir.mkdir(parents=True, exist_ok=True)
    for name, partition in (("train.csv", train), ("test.csv", test)):
        with (output_dir / name).open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(("url", "label"))
            writer.writerows(partition)

    def class_counts(partition):
        counts = Counter(label for _, label in partition)
        return {"benign": counts["0"], "malicious": counts["1"]}

    manifest = {
        "dataset": {
            "name": args.dataset_name,
            "source": args.source,
            "snapshot_date": args.snapshot_date,
            "license": args.license_name,
            "citation": args.citation,
            "task": args.task,
            "source_csv_sha256": file_sha256(source_csv),
        },
        "preparation": {
            "created_at": datetime.now(timezone.utc).isoformat(),
            "input_valid_rows": len(rows),
            "invalid_urls_removed": invalid_urls,
            "duplicate_urls_removed": len(rows) - len(unique),
            "group_key": "registrable domain from bundled Public Suffix List; host fallback",
            "test_fraction_target": args.test_fraction,
            "seed": args.seed,
            "partition_method": "stable SHA-256 assignment of whole domain groups",
        },
        "partitions": {
            "train": {"rows": len(train), "groups": len(train_groups), "classes": class_counts(train)},
            "test": {"rows": len(test), "groups": len(test_groups), "classes": class_counts(test)},
        },
        "warning": "Labels inherit source limitations. A benign label is not proof of current safety; do not visit submitted URLs. Keep generated data local unless source terms explicitly allow redistribution.",
    }
    (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path, help="Local source CSV with url,label columns")
    parser.add_argument("output_dir", type=Path, help="Local output directory")
    parser.add_argument("--dataset-name", required=True)
    parser.add_argument("--source", required=True, help="Dataset URL or source reference")
    parser.add_argument("--snapshot-date", required=True, help="Source snapshot date (YYYY-MM-DD)")
    parser.add_argument("--license", required=True, dest="license_name")
    parser.add_argument("--citation", required=True)
    parser.add_argument("--task", default="phishing URL detection")
    parser.add_argument("--test-fraction", type=float, default=0.2)
    parser.add_argument("--seed", default="linkshield-v1")
    args = parser.parse_args()
    if not 0.05 <= args.test_fraction <= 0.5:
        parser.error("--test-fraction must be between 0.05 and 0.5")
    manifest = prepare(args.csv.resolve(), args.output_dir.resolve(), args)
    print(json.dumps(manifest["partitions"], indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        print(f"Dataset preparation failed: {error}", file=sys.stderr)
        raise SystemExit(2)
