# Dataset workflow

## Recommended starting point: PhreshPhish

[PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) is the recommended research benchmark for this project. Its repository describes phishing and benign URL/HTML pairs, labels, and collection dates, and declares CC BY 4.0 with use limited to anti-phishing research. Cite the dataset paper when reporting results. Its test split is about 48 GB, so this repository does not download or redistribute it. Download only what your machine can handle, and keep source data and generated files under the ignored `data/` directory.

The evaluator needs a CSV with `url,label` columns. Labels may be `0`/`1`, `benign`/`phish`, or `benign`/`phishing`. If exporting from PhreshPhish, retain only the URL and label columns; do not fetch the URLs or HTML. Record the actual source snapshot date and citation rather than guessing them. A small subset is useful for checking the workflow, but do not present a small or convenience sample as a representative accuracy benchmark.

### Stream evaluation without a full local download

Install the optional dataset reader (kept out of the app's production dependencies):

```bash
python -m pip install -r backend/requirements-evaluation.txt
```

Run a small shuffled exploratory sample:

```bash
python scripts/evaluate_phreshphish.py --split test --limit 1000 --seed 2026 --output evaluation/phreshphish-sample.json
```

Run the entire held-out split with `--limit 0`. Hugging Face streaming avoids storing the full dataset on disk and the script requests only the `url` and `label` columns. A full run still reads the test split over the network (roughly 48 GB according to the dataset card). The script pins the run to the dataset revision SHA it resolved at start and includes that SHA in its report. Use a limited sample to check the pipeline only; it is not a replacement for full-benchmark metrics.

## Prepare domain-separated partitions

From the repository root, after installing backend requirements:

```bash
python scripts/prepare_dataset.py data/raw/phreshphish.csv data/processed/phreshphish \
  --dataset-name PhreshPhish \
  --source https://huggingface.co/datasets/phreshphish/phreshphish \
  --snapshot-date YYYY-MM-DD \
  --license "CC BY 4.0; anti-phishing research use" \
  --citation "Dalton et al., PhreshPhish, arXiv:2507.10854"
```

This writes `train.csv`, `test.csv`, and a provenance `manifest.json`. Assignment is deterministic by registrable domain, so URLs from the same domain cannot land in both partitions. The manifest records the input SHA-256, class balance, group counts, split fraction and seed. Run evaluation on the held-out partition:

```bash
python scripts/evaluate.py data/processed/phreshphish/test.csv \
  --dataset-name PhreshPhish --source https://huggingface.co/datasets/phreshphish/phreshphish \
  --collected-at YYYY-MM-DD --license "CC BY 4.0; anti-phishing research use" \
  --task phishing --output evaluation/phreshphish.json
```

Use the train partition only when changing heuristics or thresholds. After tuning, evaluate once on the held-out partition. Reusing the test partition to tune rules invalidates it as an independent evaluation set.

## Interpretation and handling

- The dataset includes benign and phishing URLs; it does not cover every malicious URL category, such as malware downloads.
- Labels and collection dates are source claims, not a guarantee that a URL is currently live or malicious. A benign label does not prove safety.
- Metrics depend on the dataset's class balance and source collection process. Report those with precision, recall, false-positive rate and the confusion counts; do not present the heuristic score as a probability.
- Treat every URL as untrusted text. The preparation and evaluation scripts analyze strings offline and must not open, resolve or fetch listed destinations.
- Dataset files and generated partitions are git-ignored. Do not commit data unless the source license clearly allows redistribution and attribution requirements are met.

PhreshPhish dataset description, scale, fields, update history, license and citation: [dataset card](https://huggingface.co/datasets/phreshphish/phreshphish). Current card states approximately 48 GB for its test split and CC BY 4.0 for anti-phishing research.
