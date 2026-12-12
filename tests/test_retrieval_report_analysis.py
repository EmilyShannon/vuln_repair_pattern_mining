import csv
import json
from itertools import product
from pathlib import Path
import subprocess
import sys

import pytest

from eval.scripts.analyze_retrieval_reports import (
    MODEL_OPTIONS,
    discover_top_k_values,
    select_latest_reports,
    validate_sample_totals,
)


def _report():
    return {
        "summary_provider": "openai",
        "summary_model": "model-a",
        "tree_provider": "openai",
        "tree_model": "model-a",
        "retrieval_provider": "openai",
        "retrieval_model": "model-a",
        "top_k": 1,
        "overall": {"correct": 1, "misses": 1, "errors": 0, "total": 2},
        "per_cwe": {
            "CWE-1": {"correct": 1, "misses": 1, "errors": 0, "total": 2}
        },
    }


def test_selects_latest_run_that_has_retrieval_reports(tmp_path):
    trees_root = tmp_path / "trees"
    route = (
        trees_root
        / "dataset"
        / "openai"
        / "model-a"
        / "openai"
        / "model-a"
    )
    older_report = route / "20260101_000000" / "retrieval_reports" / "report.json"
    older_report.parent.mkdir(parents=True)
    older_report.write_text(json.dumps(_report()), encoding="utf-8")
    (route / "20260102_000000").mkdir()

    selected, missing = select_latest_reports(
        trees_root, "dataset", model_options=(("openai", "model-a"),)
    )

    assert not missing
    assert len(selected) == 1
    assert selected[0]["path"] == older_report


def test_expected_total_selects_latest_report_with_matching_sample_count(tmp_path):
    trees_root = tmp_path / "trees"
    route = (
        trees_root
        / "dataset"
        / "openai"
        / "model-a"
        / "openai"
        / "model-a"
    )
    matching_report = route / "20260101_000000" / "retrieval_reports" / "report.json"
    matching_report.parent.mkdir(parents=True)
    matching_report.write_text(json.dumps(_report()), encoding="utf-8")
    newer_report = route / "20260102_000000" / "retrieval_reports" / "report.json"
    newer_report.parent.mkdir(parents=True)
    newer_report.write_text(
        json.dumps(
            {
                **_report(),
                "overall": {"correct": 2, "misses": 1, "errors": 0, "total": 3},
            }
        ),
        encoding="utf-8",
    )

    selected, missing = select_latest_reports(
        trees_root,
        "dataset",
        model_options=(("openai", "model-a"),),
        expected_total_examples=2,
    )

    assert not missing
    assert len(selected) == 1
    assert selected[0]["path"] == matching_report


def test_discovers_all_top_k_values_and_filters_expected_total(tmp_path):
    reports_dir = (
        tmp_path
        / "trees"
        / "dataset"
        / "openai"
        / "model-a"
        / "openai"
        / "model-a"
        / "20260101_000000"
        / "retrieval_reports"
    )
    reports_dir.mkdir(parents=True)
    for top_k, total in ((1, 2), (3, 3)):
        report = {
            **_report(),
            "top_k": top_k,
            "overall": {
                "correct": total,
                "misses": 0,
                "errors": 0,
                "total": total,
            },
        }
        (reports_dir / f"report_k{top_k}.json").write_text(
            json.dumps(report), encoding="utf-8"
        )

    trees_root = tmp_path / "trees"
    model_options = (("openai", "model-a"),)
    assert discover_top_k_values(
        trees_root, "dataset", model_options=model_options
    ) == [1, 3]
    assert discover_top_k_values(
        trees_root,
        "dataset",
        model_options=model_options,
        expected_total_examples=2,
    ) == [1]


def test_sample_totals_must_match_across_selected_reports(tmp_path):
    report = _report()
    entries = [
        {"report": report, "path": tmp_path / "first.json"},
        {"report": report, "path": tmp_path / "second.json"},
    ]
    assert validate_sample_totals(entries) == 2

    entries[1] = {
        "report": {
            **report,
            "overall": {"correct": 2, "misses": 1, "errors": 0, "total": 3},
            "per_cwe": {
                "CWE-1": {"correct": 2, "misses": 1, "errors": 0, "total": 3}
            },
        },
        "path": tmp_path / "different-total.json",
    }
    with pytest.raises(ValueError, match="different total sample counts"):
        validate_sample_totals(entries)


def test_complete_report_matrix_generates_results_and_plots(tmp_path):
    trees_root = tmp_path / "trees"
    dataset_root = trees_root / "dataset"
    run_id = "20260101_000000"

    for combination_index, (summary, tree_model, retrieval) in enumerate(
        product(MODEL_OPTIONS, repeat=3)
    ):
        route = (
            dataset_root
            / summary[0]
            / summary[1].replace(":", "_")
            / tree_model[0]
            / tree_model[1].replace(":", "_")
            / run_id
        )
        reports_dir = route / "retrieval_reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        per_cwe = {}
        trees = []
        for cwe_index in range(3):
            cwe_id = f"CWE-{100 + cwe_index}"
            node_count = cwe_index + 1
            tree_file = route / cwe_id / "tree.json"
            tree_file.parent.mkdir(exist_ok=True)
            nodes = {
                str(index): {
                    "children": [str(index + 1)] if index + 1 < node_count else []
                }
                for index in range(node_count)
            }
            tree_file.write_text(
                json.dumps({"nodes": nodes, "max_depth": node_count - 1}),
                encoding="utf-8",
            )
            trees.append(
                {
                    "cwe_id": cwe_id,
                    "tree_file": str(tree_file),
                    "max_depth": node_count - 1,
                }
            )
            correct = 1 + ((combination_index + cwe_index) % 2)
            per_cwe[cwe_id] = {
                "correct": correct,
                "misses": 2 - correct,
                "errors": 0,
                "total": 2,
            }
        report = {
            "summary_provider": summary[0],
            "summary_model": summary[1],
            "tree_provider": tree_model[0],
            "tree_model": tree_model[1],
            "retrieval_provider": retrieval[0],
            "retrieval_model": retrieval[1],
            "top_k": 1,
            "overall": {
                "correct": sum(metrics["correct"] for metrics in per_cwe.values()),
                "misses": sum(metrics["misses"] for metrics in per_cwe.values()),
                "errors": 0,
                "total": 6,
            },
            "per_cwe": per_cwe,
            "trees": trees,
        }
        for top_k in (1, 2):
            report_for_k = {**report, "top_k": top_k}
            if top_k == 2:
                report_for_k["per_cwe"] = {
                    cwe_id: {**metrics, "correct": 2, "misses": 0}
                    for cwe_id, metrics in per_cwe.items()
                }
                report_for_k["overall"] = {
                    "correct": 6,
                    "misses": 0,
                    "errors": 0,
                    "total": 6,
                }
            report_path = (
                reports_dir / f"{retrieval[0]}_{retrieval[1]}_k{top_k}.json"
            )
            report_path.write_text(json.dumps(report_for_k), encoding="utf-8")

    output_dir = tmp_path / "analysis"
    script = (
        Path(__file__).resolve().parents[1]
        / "eval"
        / "scripts"
        / "analyze_retrieval_reports.py"
    )
    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "--dataset",
            "dataset",
            "--trees-root",
            str(trees_root),
            "--expected-total-examples",
            "6",
            "--output-dir",
            str(output_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert "Validated 6 total samples in each of 16 selected reports." in result.stdout
    with (output_dir / "top_k_effects.csv").open(
        newline="", encoding="utf-8"
    ) as handle:
        effects = list(csv.DictReader(handle))
    assert len(effects) == 1
    assert effects[0]["reference_top_k"] == "1"
    assert effects[0]["comparison_top_k"] == "2"
    assert float(effects[0]["difference"]) > 0
    assert effects[0]["paired_model_combinations"] == "8"
    for filename in (
        "model_comparison.csv",
        "tree_factor_correlations.csv",
        "cwe_deviations.csv",
        "model_axis_effects.csv",
        "top_k_effects.csv",
        "accuracy_by_model_combination.png",
        "accuracy_by_top_k.png",
        "leaf_count_vs_cwe_accuracy.png",
        "tree_max_depth_vs_cwe_accuracy.png",
        "model_axis_effects.png",
    ):
        assert (output_dir / filename).is_file()


def test_single_report_mode_reports_per_cwe_outliers_and_tree_correlation(tmp_path):
    trees_root = tmp_path / "trees"
    trees = []
    per_cwe = {}
    for index in range(4):
        cwe_id = f"CWE-{index + 1}"
        tree_file = trees_root / cwe_id / "tree.json"
        tree_file.parent.mkdir(parents=True)
        depth = index
        leaf_count = index + 1
        chain = {
            str(node): {
                "children": [str(node + 1)] if node < depth else [],
            }
            for node in range(depth + 1)
        }
        extra_leaves = [
            str(node) for node in range(depth + 1, depth + leaf_count)
        ]
        if extra_leaves:
            chain["0"]["children"].extend(extra_leaves)
            chain.update({node: {"children": []} for node in extra_leaves})
        tree_file.write_text(
            json.dumps({"nodes": chain, "max_depth": depth}),
            encoding="utf-8",
        )
        trees.append(
            {
                "cwe_id": cwe_id,
                "tree_file": str(tree_file),
                "max_depth": depth,
            }
        )
        correct = 100 if index == 0 else 0
        per_cwe[cwe_id] = {
            "correct": correct,
            "misses": 100 - correct,
            "errors": 0,
            "total": 100,
        }
    report_path = tmp_path / "report.json"
    report_path.write_text(
        json.dumps(
            {
                **_report(),
                "overall": {"correct": 100, "misses": 300, "errors": 0, "total": 400},
                "per_cwe": per_cwe,
                "trees": trees,
            }
        ),
        encoding="utf-8",
    )
    output_dir = tmp_path / "analysis"
    script = (
        Path(__file__).resolve().parents[1]
        / "eval"
        / "scripts"
        / "analyze_retrieval_reports.py"
    )
    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "--report-file",
            str(report_path),
            "--trees-root",
            str(trees_root),
            "--output-dir",
            str(output_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert "CWE-1 above average" in result.stdout
    assert "leaf_count: Pearson r=-" in result.stdout
    assert "max_depth: Pearson r=-" in result.stdout
    with (output_dir / "per_cwe_accuracy.csv").open(
        newline="", encoding="utf-8"
    ) as handle:
        accuracies = list(csv.DictReader(handle))
    assert len(accuracies) == 4
    assert accuracies[0]["accuracy"] == "1.0"
    assert [row["leaf_count"] for row in accuracies] == ["1", "2", "3", "4"]
    assert [row["max_depth"] for row in accuracies] == ["0", "1", "2", "3"]
    with (output_dir / "tree_factor_correlations.csv").open(
        newline="", encoding="utf-8"
    ) as handle:
        correlations = list(csv.DictReader(handle))
    assert [row["factor"] for row in correlations] == ["leaf_count", "max_depth"]
    assert float(correlations[0]["pearson_r"]) < 0
    assert float(correlations[1]["pearson_r"]) < 0
    assert (output_dir / "leaf_count_vs_cwe_accuracy.png").is_file()
    assert (output_dir / "tree_max_depth_vs_cwe_accuracy.png").is_file()
    with (output_dir / "cwe_deviations.csv").open(
        newline="", encoding="utf-8"
    ) as handle:
        deviations = list(csv.DictReader(handle))
    assert deviations[0]["significant"] == "True"


def test_infers_missing_depth_from_latest_tree_for_each_cwe(tmp_path):
    trees_root = tmp_path / "trees"
    config_root = (
        trees_root
        / "dataset"
        / "openai"
        / "summary-model"
        / "openai"
        / "tree-model"
    )
    old_run = config_root / "20261201_000000"
    new_run = config_root / "20261202_000000"

    def write_chain(run_dir, cwe_id, depth):
        cwe_dir = run_dir / f"{cwe_id}_{depth + 1}"
        cwe_dir.mkdir(parents=True)
        nodes = {
            str(index): {
                "children": [str(index + 1)] if index < depth else [],
            }
            for index in range(depth + 1)
        }
        tree_file = cwe_dir / "tree.json"
        tree_file.write_text(
            json.dumps({"root": "0", "nodes": nodes}), encoding="utf-8"
        )
        return tree_file

    old_cwe1 = write_chain(old_run, "CWE-1", 1)
    latest_cwe1 = write_chain(new_run, "CWE-1", 3)
    latest_cwe2 = write_chain(new_run, "CWE-2", 2)
    latest_cwe3 = write_chain(new_run, "CWE-3", 1)
    report_path = old_run / "retrieval_reports" / "report.json"
    report_path.parent.mkdir(parents=True)
    report = {
        **_report(),
        "trees_dir": str(old_run),
        "top_k": 1,
        "overall": {"correct": 2, "misses": 1, "errors": 0, "total": 3},
        "per_cwe": {
            f"CWE-{index}": {
                "correct": 1 if index != 2 else 0,
                "misses": 0 if index != 2 else 1,
                "errors": 0,
                "total": 1,
            }
            for index in range(1, 4)
        },
        "trees": [{"cwe_id": "CWE-1", "tree_file": str(old_cwe1)}],
    }
    report_path.write_text(json.dumps(report), encoding="utf-8")
    output_dir = tmp_path / "analysis"
    script = (
        Path(__file__).resolve().parents[1]
        / "eval"
        / "scripts"
        / "analyze_retrieval_reports.py"
    )

    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "--report-file",
            str(report_path),
            "--trees-root",
            str(trees_root),
            "--output-dir",
            str(output_dir),
            "--infer-missing-depth",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    with (output_dir / "per_cwe_accuracy.csv").open(
        newline="", encoding="utf-8"
    ) as handle:
        rows = {row["cwe_id"]: row for row in csv.DictReader(handle)}
    assert rows["CWE-1"]["max_depth"] == "3"
    assert rows["CWE-2"]["max_depth"] == "2"
    assert rows["CWE-3"]["max_depth"] == "1"
    assert latest_cwe1.is_file()
    assert latest_cwe2.is_file()
    assert latest_cwe3.is_file()


def test_multiple_explicit_reports_plot_different_top_k_values_together(tmp_path):
    trees_root = tmp_path / "trees"
    tree_entries = []
    for index in range(1, 4):
        cwe_id = f"CWE-{index}"
        tree_file = trees_root / cwe_id / "tree.json"
        tree_file.parent.mkdir(parents=True, exist_ok=True)
        tree_file.write_text(
            json.dumps(
                {
                    "root": "0",
                    "max_depth": index,
                    "nodes": {
                        "0": {"children": ["1"]},
                        "1": {"children": []},
                    },
                }
            ),
            encoding="utf-8",
        )
        tree_entries.append({"cwe_id": cwe_id, "tree_file": str(tree_file)})

    report_paths = []
    for top_k in (1, 3):
        correct = 0 if top_k == 1 else 1
        per_cwe = {
            f"CWE-{index}": {
                "correct": correct,
                "misses": 1 - correct,
                "errors": 0,
                "total": 1,
            }
            for index in range(1, 4)
        }
        report_path = tmp_path / f"report_k{top_k}.json"
        report_path.write_text(
            json.dumps(
                {
                    **_report(),
                    "top_k": top_k,
                    "overall": {
                        "correct": correct * 3,
                        "misses": (1 - correct) * 3,
                        "errors": 0,
                        "total": 3,
                    },
                    "per_cwe": per_cwe,
                    "trees": tree_entries,
                }
            ),
            encoding="utf-8",
        )
        report_paths.append(report_path)

    output_dir = tmp_path / "analysis"
    script = (
        Path(__file__).resolve().parents[1]
        / "eval"
        / "scripts"
        / "analyze_retrieval_reports.py"
    )
    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "--report-files",
            *(str(path) for path in report_paths),
            "--trees-root",
            str(trees_root),
            "--output-dir",
            str(output_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    with (output_dir / "model_comparison.csv").open(
        newline="", encoding="utf-8"
    ) as handle:
        model_rows = list(csv.DictReader(handle))
    assert {row["top_k"] for row in model_rows} == {"1", "3"}
    assert (output_dir / "accuracy_by_top_k.png").is_file()
    assert (output_dir / "tree_max_depth_vs_cwe_accuracy.png").is_file()
    with (output_dir / "top_k_effects.csv").open(
        newline="", encoding="utf-8"
    ) as handle:
        effects = list(csv.DictReader(handle))
    assert effects[0]["reference_top_k"] == "1"
    assert effects[0]["comparison_top_k"] == "3"
