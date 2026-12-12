import json
import re
from types import SimpleNamespace

from vulnrepair.retrieval.models import RetrievalMatch, RetrievalResult
from vulnrepair.retrieval import GuidanceRetriever

import scripts.test_leaf_retrieval as retrieval_script
from scripts.test_leaf_retrieval import (
    _most_recent_tree_files,
    evaluate_retrieval_result,
    run_retrieval_checks,
)


def test_retrieval_check_calls_public_guidance_retriever(monkeypatch, tmp_path):
    from retrieval import retrieve_guidance as retrieval_module

    calls = []

    def fake_retrieve_guidance(**kwargs):
        calls.append(kwargs)
        return "guidance", "summary", "leaf", "explanation"

    monkeypatch.setattr(
        retrieval_module, "retrieve_guidance", fake_retrieve_guidance
    )
    tree = {
        "nodes": {
            "leaf": {
                "node_id": "leaf",
                "depth": 0,
                "children": [],
                "cve_id": "CVE-2024-1234",
                "vulnerable_code": "return unsafe_input;",
            }
        }
    }
    retriever = GuidanceRetriever(object(), "openai", "test-model")

    exit_code = run_retrieval_checks(
        tree,
        [tree["nodes"]["leaf"]],
        retriever,
        "CWE-79",
        None,
        str(tmp_path / "cache.csv"),
    )

    assert exit_code["correct"] == 1
    assert exit_code["misses"] == 0
    assert exit_code["errors"] == 0
    assert calls[0]["vul_code"] == "return unsafe_input;"
    assert calls[0]["cwe_id"] == "CWE-79"
    assert calls[0]["tree_json"] is tree


def test_retrieval_result_passes_when_matched_node_has_expected_cve():
    tree = {
        "nodes": {
            "leaf": {
                "node_id": "leaf",
                "depth": 0,
                "children": [],
                "cve_id": "CVE-2024-1234",
            },
            "root": {
                "node_id": "root",
                "depth": 1,
                "children": ["leaf"],
            },
        }
    }
    result = RetrievalResult("", "", "leaf", None)

    direct_match, in_path, returned_ids = evaluate_retrieval_result(
        result, "CVE-2024-1234", "leaf", tree
    )

    assert direct_match
    assert in_path
    assert returned_ids == {"leaf", "root"}


def test_retrieval_result_passes_when_expected_cve_node_is_in_returned_path():
    tree = {
        "nodes": {
            "leaf": {
                "node_id": "leaf",
                "depth": 0,
                "children": [],
            },
            "cve-node": {
                "node_id": "cve-node",
                "depth": 1,
                "children": ["leaf"],
                "cve_id": "CVE-2024-1234",
            },
            "root": {
                "node_id": "root",
                "depth": 2,
                "children": ["cve-node"],
            },
        }
    }
    result = RetrievalResult("", "", "leaf", None)

    direct_match, in_path, returned_ids = evaluate_retrieval_result(
        result, "CVE-2024-1234", "cve-node", tree
    )

    assert not direct_match
    assert in_path
    assert returned_ids == {"leaf", "cve-node", "root"}


def test_retrieval_result_checks_paths_for_all_top_k_matches():
    tree = {
        "nodes": {
            "first-match": {
                "node_id": "first-match",
                "depth": 0,
                "children": [],
            },
            "expected": {
                "node_id": "expected",
                "depth": 0,
                "children": [],
                "cve_id": "CVE-2024-1234",
            },
        }
    }
    result = RetrievalResult(
        "",
        "",
        "first-match",
        "First-ranked match.",
        matches=[
            RetrievalMatch("first-match", "First-ranked match."),
            RetrievalMatch("expected", "Second-ranked match."),
        ],
    )

    direct_match, in_path, returned_ids = evaluate_retrieval_result(
        result, "CVE-2024-1234", "expected", tree
    )

    assert direct_match
    assert in_path
    assert returned_ids == {"first-match", "expected"}


def test_retrieval_result_fails_when_expected_cve_node_is_not_in_path():
    tree = {
        "nodes": {
            "leaf": {
                "node_id": "leaf",
                "depth": 0,
                "children": [],
            },
            "target": {
                "node_id": "target",
                "depth": 1,
                "children": [],
                "cve_id": "CVE-2024-1234",
            },
        }
    }
    result = RetrievalResult("", "", "leaf", None)

    direct_match, in_path, returned_ids = evaluate_retrieval_result(
        result, "CVE-2024-1234", "target", tree
    )

    assert not direct_match
    assert not in_path
    assert returned_ids == {"leaf"}


def test_retrieval_checks_records_errors_separately_from_misses(tmp_path):
    tree = {
        "nodes": {
            "correct": {
                "node_id": "correct",
                "depth": 0,
                "children": [],
                "cve_id": "CVE-2024-1111",
            },
            "miss": {
                "node_id": "miss",
                "depth": 0,
                "children": [],
                "cve_id": "CVE-2024-2222",
            },
            "error": {
                "node_id": "error",
                "depth": 0,
                "children": [],
                "cve_id": "CVE-2024-3333",
            },
        }
    }

    class FakeRetriever:
        def retrieve(self, query):
            if query.vulnerable_code == "error":
                raise RuntimeError("request failed")
            if query.vulnerable_code == "miss":
                return RetrievalResult("", "", None, None)
            return RetrievalResult("", "", "correct", None)

    for node_id, node in tree["nodes"].items():
        node["vulnerable_code"] = node_id

    result = run_retrieval_checks(
        tree,
        list(tree["nodes"].values()),
        FakeRetriever(),
        "CWE-79",
        None,
        str(tmp_path / "cache.csv"),
    )

    assert result["correct"] == 1
    assert result["misses"] == 1
    assert result["errors"] == 1
    assert [failure["status"] for failure in result["failures"]] == ["miss", "error"]


def test_most_recent_tree_files_supports_epoch_and_formatted_timestamps(tmp_path):
    older = tmp_path / "CWE-310_20261119_083614"
    newer = tmp_path / "CWE-310_1795095474"
    other_cwe = tmp_path / "CWE-79_1795095101"
    for directory in (older, newer, other_cwe):
        directory.mkdir()

    assert _most_recent_tree_files(tmp_path) == [
        newer / "tree.json",
        other_cwe / "tree.json",
    ]


def test_most_recent_tree_files_filters_by_run_start(tmp_path):
    old = tmp_path / "CWE-310_1795095101"
    new = tmp_path / "CWE-310_1795095474"
    unrelated = tmp_path / "CWE-79_1795095101"
    for directory in (old, new, unrelated):
        directory.mkdir()

    assert _most_recent_tree_files(tmp_path, time_after=1795095474) == [
        new / "tree.json",
    ]


def test_persistent_cache_directory_is_reused_per_model_configuration(tmp_path):
    cache_root = tmp_path / "caches"
    configuration = (
        "openai",
        "summary:model",
        "ollama",
        "tree:model",
        "openai",
        "retrieval:model",
    )
    first = retrieval_script._persistent_cache_directory(
        cache_root, *configuration
    )
    second = retrieval_script._persistent_cache_directory(
        cache_root, *configuration
    )

    assert first == second
    assert first.relative_to(cache_root).parts[:6] == (
        "openai",
        "summary_model",
        "ollama",
        "tree_model",
        "openai",
        "retrieval_model",
    )
    assert re.fullmatch(r"\d{8}_\d{6}", first.name)
    cache_path = retrieval_script._cache_path_for_tree(
        None,
        tmp_path / "trees" / "CWE-79_20240101_000000" / "tree.json",
        tmp_path / "trees",
        first,
        2,
        cwe_id="CWE-79",
        cache_per_cwe=True,
    )
    assert cache_path == first / "CWE-79.csv"
    assert retrieval_script._persistent_cache_directory(
        cache_root, *configuration[:-1], "another-model"
    ) != first


def test_main_checks_only_latest_tree_per_cwe_and_writes_cumulative_report(
    monkeypatch, tmp_path
):
    trees_dir = tmp_path / "trees"
    report_path = tmp_path / "report.json"
    persistent_cache_dir = tmp_path / "persistent-cache"
    cache_paths = []

    def write_tree(cwe_id, timestamp, examples):
        tree_file = trees_dir / f"{cwe_id}_{timestamp}" / "tree.json"
        tree_file.parent.mkdir(parents=True)
        tree = {
            "max_depth": 0,
            "nodes": {
                node_id: {
                    "node_id": node_id,
                    "depth": 0,
                    "children": [],
                    "cve_id": cve_id_value,
                    "vulnerable_code": code,
                }
                for node_id, cve_id_value, code in examples
            }
        }
        tree_file.write_text(json.dumps(tree), encoding="utf-8")

    write_tree(
        "CWE-79",
        "20240101_000000",
        [("old", "CVE-2023-0001", "old")],
    )
    write_tree(
        "CWE-79",
        "20240102_000000",
        [
            ("good", "CVE-2024-1111", "good"),
            ("miss", "CVE-2024-2222", "miss"),
            ("error", "CVE-2024-3333", "error"),
        ],
    )
    write_tree(
        "CWE-20",
        "20240101_000000",
        [("good", "CVE-2024-4444", "good")],
    )
    monkeypatch.setattr(
        retrieval_script,
        "parse_args",
        lambda: SimpleNamespace(
            trees_dir=trees_dir,
            provider="openai",
            model="test-model",
            summary_provider="ollama",
            summary_model="summary-test-model",
            tree_provider="ollama",
            tree_model="tree-test-model",
            cache=True,
            cache_path=None,
            description=None,
            report=report_path,
        ),
    )
    monkeypatch.setattr(retrieval_script, "_create_client", lambda provider: object())
    monkeypatch.setattr(
        retrieval_script,
        "_persistent_cache_directory",
        lambda *args: persistent_cache_dir,
    )

    class FakeRetriever:
        def __init__(self, client, provider, model):
            pass

        def retrieve(self, query):
            cache_paths.append(query.cache_path)
            if query.vulnerable_code == "error":
                raise RuntimeError("request failed")
            if query.vulnerable_code == "miss":
                return RetrievalResult("", "", None, None)
            node = next(
                node
                for node in query.tree["nodes"].values()
                if node["vulnerable_code"] == query.vulnerable_code
            )
            return RetrievalResult("", "", node["node_id"], None)

    monkeypatch.setattr(retrieval_script, "GuidanceRetriever", FakeRetriever)

    assert retrieval_script.main() == 1

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["per_cwe"]["CWE-79"]["correct"] == 1
    assert report["per_cwe"]["CWE-79"]["misses"] == 1
    assert report["per_cwe"]["CWE-79"]["errors"] == 1
    assert report["per_cwe"]["CWE-79"]["max_depth"] == 0
    assert report["per_cwe"]["CWE-20"]["accuracy"] == 1
    assert report["per_cwe"]["CWE-20"]["max_depth"] == 0
    assert report["overall"]["accuracy"] == 0.5
    assert report["retrieval_provider"] == "openai"
    assert report["retrieval_model"] == "test-model"
    assert report["summary_provider"] == "ollama"
    assert report["summary_model"] == "summary-test-model"
    assert report["tree_provider"] == "ollama"
    assert report["tree_model"] == "tree-test-model"
    assert [failure["status"] for failure in report["failures"]] == ["miss", "error"]
    assert len(report["trees"]) == 2
    assert {
        summary["tree_file"] for summary in report["trees"]
    } == {
        str(trees_dir / "CWE-79_20240102_000000" / "tree.json"),
        str(trees_dir / "CWE-20_20240101_000000" / "tree.json"),
    }
    assert {summary["max_depth"] for summary in report["trees"]} == {0}
    assert set(cache_paths) == {
        str(persistent_cache_dir / "CWE-20.csv"),
        str(persistent_cache_dir / "CWE-79.csv"),
    }
