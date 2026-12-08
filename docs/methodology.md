# Detection methodology
Each implemented rule has a stable identifier, severity, condition, maximum point contribution, evidence, explanation and action in backend/app/engine.py. Category limits: domain 25, structure 20, patterns 20, impersonation 20, intelligence 15. The contribution of a matching rule is limited to the remaining category capacity; order is deterministic, so later correlated warnings may contribute zero. A confirmed URLhaus origin match adds an explicit adjustment to reach at least 75. Thresholds: 0–24 low, 25–49 moderate, 50–74 high, 75–100 critical. This score is not a probability. Thresholds and weights are source-configurable, not admin-editable.

Offline public suffix lists are bundled by tldextract; private suffixes included. Punycode is normalized with IDNA. No target DNS resolution, HTTP requests, TLS inspection or redirection following. Brand dictionary is deliberately small and approximate; domain suffix alone is not considered malicious. Keyword matches alone cannot cause moderate risk. No machine learning or calibrated probability.

Research contribution: combining independently explainable lexical, structural, brand and optional origin reputation signals with category caps and explicit match override. Not a claim of algorithmic novelty without research validation.

Run from root after installing backend requirements:
```bash
python scripts/evaluate.py /path/to/held_out_urls.csv
```
CSV headers: url,label; 1=malicious, 0=benign. Obtain appropriately licensed, timestamped labels from sources such as URLhaus (malware) or PhishTank (phishing), plus reputable benign lists; do not assume popular domains are uniformly benign. Split by registrable domain or time before tuning and evaluating. Audit conflicting labels and duplicates. The script compares simple rules, lexical-only and multi-signal local thresholds, with precision, recall, F1, accuracy, FPR and shared extraction latency. It does not report independent baseline runtime. No dataset was provided and no accuracy or novelty superiority is asserted.
