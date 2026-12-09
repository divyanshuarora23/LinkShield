import sys
import types
import csv
from types import SimpleNamespace

from scripts import evaluate_phreshphish
from scripts import prepare_dataset
from app.engine import parse


def test_normalize_phreshphish_labels():
    assert evaluate_phreshphish.normalize_label("phish") == 1
    assert evaluate_phreshphish.normalize_label("benign") == 0
    assert evaluate_phreshphish.normalize_label(1) == 1


def test_streaming_eval_projects_columns_and_pins_revision(monkeypatch):
    calls = {}

    class Rows:
        def __init__(self, values):
            self.values = values

        def shuffle(self, seed, buffer_size):
            calls["shuffle"] = (seed, buffer_size)
            return self

        def take(self, limit):
            calls["take"] = limit
            return self.values[:limit]

        def __iter__(self):
            return iter(self.values)

    def load_dataset(name, **kwargs):
        calls["dataset"] = name
        calls["load"] = kwargs
        return Rows([
            {"url": "https://127.0.0.1", "label": "phish"},
            {"url": "https://example.com", "label": "benign"},
        ])

    class FakeHfApi:
        def dataset_info(self, name, revision):
            calls["info"] = (name, revision)
            return SimpleNamespace(sha="pinned-commit")

    monkeypatch.setitem(sys.modules, "datasets", types.SimpleNamespace(load_dataset=load_dataset))
    monkeypatch.setitem(sys.modules, "huggingface_hub", types.SimpleNamespace(HfApi=FakeHfApi))

    report = evaluate_phreshphish.evaluate(split="test", limit=2, seed=19)

    assert calls["info"] == ("phreshphish/phreshphish", "main")
    assert calls["load"] == {
        "split": "test",
        "revision": "pinned-commit",
        "streaming": True,
        "columns": ["url", "label"],
    }
    assert calls["shuffle"] == (19, 20)
    assert calls["take"] == 2
    assert report["revision"] == "pinned-commit"
    assert report["processed_valid_urls"] == 2
    assert report["results"]["simple_rules"]["confusion"] == {
        "tp": 1,
        "tn": 1,
        "fp": 0,
        "fn": 0,
    }


def test_dataset_preparation_keeps_registrable_domains_together(tmp_path):
    source = tmp_path / "source.csv"
    domains = [f"site{index}.com" for index in range(12)]
    with source.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("url", "label"))
        for index, domain in enumerate(domains):
            writer.writerow((f"https://{domain}/login", "phish" if index % 2 else "benign"))
            writer.writerow((f"https://www.{domain}/account", "phish" if index % 2 else "benign"))
    args = SimpleNamespace(
        test_fraction=0.5,
        seed="split-test",
        dataset_name="sample",
        source="test source",
        snapshot_date="2026-12-09",
        license_name="CC BY 4.0",
        citation="sample citation",
        task="phishing",
    )

    result = prepare_dataset.prepare(source, tmp_path / "prepared", args)

    def registrable_domains(filename):
        with (tmp_path / "prepared" / filename).open(encoding="utf-8", newline="") as stream:
            return {parse(row["url"])[5] for row in csv.DictReader(stream)}

    train_domains = registrable_domains("train.csv")
    test_domains = registrable_domains("test.csv")
    assert train_domains.isdisjoint(test_domains)
    assert train_domains | test_domains == set(domains)
    assert result["partitions"]["train"]["rows"] + result["partitions"]["test"]["rows"] == 24
    assert result["preparation"]["duplicate_urls_removed"] == 0
