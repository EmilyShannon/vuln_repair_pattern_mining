#!/usr/bin/env python3
"""Compare retrieval reports across summary, tree-building, and retrieval models.

Example:
    python3 eval/scripts/analyze_retrieval_reports.py --dataset primevul_train
    python3 eval/scripts/analyze_retrieval_reports.py --dataset primevul_train --top-k 1 3 5
    python3 eval/scripts/analyze_retrieval_reports.py --report-file path/to/report.json
    python3 eval/scripts/analyze_retrieval_reports.py --report-files k1.json k3.json

If --top-k is omitted, all values found in matching reports are analyzed.
Multiple top-k values are compared in grouped accuracy plots and in a paired
per-CWE top-k effect analysis.
Use --report-file to analyze one report's per-CWE accuracy and tree-factor
correlations for leaf count and max depth without comparing model combinations.
Use --report-files to compare explicit reports (for example, reports from
different top-k values) in the same plots. --infer-missing-depth finds the
latest tree for each CWE under that report's model configuration when the
report does not explicitly include a depth.
"""

import argparse
import csv
from datetime import datetime, timezone
import itertools
import json
import math
from pathlib import Path
import re
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from scipy.stats import fisher_exact, pearsonr, spearmanr, wilcoxon


MODEL_OPTIONS = (
    ("openai", "gpt-6-luna"),
    ("ollama", "deepseek-v4.1-flash:cloud"),
)
_TIMESTAMPED_RUN = re.compile(r"^(\d{8})_(\d{6})(?:_(\d+))?$")
_SAFE_COMPONENT = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_model_directory(model: str) -> str:
    return _SAFE_COMPONENT.sub("_", model.strip())


def _run_timestamp(run_directory: Path) -> float:
    match = _TIMESTAMPED_RUN.fullmatch(run_directory.name)
    if match:
        date, clock, fractional = match.groups()
        timestamp = datetime.strptime(
            f"{date}_{clock}", "%Y%m%d_%H%M%S"
        ).replace(tzinfo=timezone.utc)
        fraction = int((fractional or "0")[:6].ljust(6, "0"))
        return timestamp.timestamp() + fraction / 1_000_000
    if run_directory.name.isdigit():
        if len(run_directory.name) >= 14 and run_directory.name.startswith(
            ("19", "20")
        ):
            try:
                timestamp = datetime.strptime(
                    run_directory.name[:14], "%Y%m%d%H%M%S"
                ).replace(tzinfo=timezone.utc)
                fraction = int(run_directory.name[14:20].ljust(6, "0") or "0")
                return timestamp.timestamp() + fraction / 1_000_000
            except ValueError:
                pass
        number = int(run_directory.name)
        if number >= 100_000_000:
            return float(number)
    return run_directory.stat().st_mtime


def _report_matches(
    report: dict,
    summary: tuple[str, str],
    tree: tuple[str, str],
    retrieval: tuple[str, str],
    top_k: int,
) -> bool:
    return (
        (report.get("summary_provider"), report.get("summary_model")) == summary
        and (report.get("tree_provider"), report.get("tree_model")) == tree
        and (
            report.get("retrieval_provider", report.get("provider")),
            report.get("retrieval_model", report.get("model")),
        )
        == retrieval
        and report.get("top_k") == top_k
    )


def select_latest_reports(
    trees_root: Path,
    dataset: str,
    model_options: tuple[tuple[str, str], ...] = MODEL_OPTIONS,
    top_k: int = 1,
    expected_total_examples: int | None = None,
) -> tuple[list[dict], list[tuple]]:
    """Choose the newest report per model combination that matches the filters."""
    dataset_root = trees_root / dataset
    if not dataset_root.is_dir():
        raise FileNotFoundError(f"Dataset tree directory not found: {dataset_root}")

    selected = []
    missing = []
    for summary, tree, retrieval in itertools.product(model_options, repeat=3):
        route = (
            dataset_root
            / summary[0]
            / _safe_model_directory(summary[1])
            / tree[0]
            / _safe_model_directory(tree[1])
        )
        candidates = []
        if route.is_dir():
            for run_directory in route.iterdir():
                reports_directory = run_directory / "retrieval_reports"
                if not reports_directory.is_dir():
                    continue
                for report_path in reports_directory.glob("*.json"):
                    with report_path.open(encoding="utf-8") as handle:
                        report = json.load(handle)
                    if not isinstance(report, dict):
                        raise ValueError(f"Expected a JSON object in {report_path}")
                    if _report_matches(report, summary, tree, retrieval, top_k):
                        if expected_total_examples is not None:
                            overall = report.get("overall")
                            if not isinstance(overall, dict):
                                raise ValueError(
                                    f"Report is missing overall counts: {report_path}"
                                )
                            total = _get_counts(
                                overall, f"{report_path}: overall"
                            )[3]
                            if total != expected_total_examples:
                                continue
                        candidates.append(
                            (
                                _run_timestamp(run_directory),
                                report_path.stat().st_mtime,
                                report_path,
                                report,
                            )
                        )
        if not candidates:
            missing.append((summary, tree, retrieval))
            continue
        _, _, report_path, report = max(candidates, key=lambda item: (item[0], item[1]))
        selected.append(
            {
                "summary": summary,
                "tree": tree,
                "retrieval": retrieval,
                "top_k": top_k,
                "path": report_path,
                "run_id": report_path.parent.parent.name,
                "report": report,
            }
        )
    return selected, missing


def discover_top_k_values(
    trees_root: Path,
    dataset: str,
    model_options: tuple[tuple[str, str], ...] = MODEL_OPTIONS,
    expected_total_examples: int | None = None,
) -> list[int]:
    """Find top-k values represented by reports matching the configured models."""
    dataset_root = trees_root / dataset
    if not dataset_root.is_dir():
        raise FileNotFoundError(f"Dataset tree directory not found: {dataset_root}")

    model_combinations = itertools.product(model_options, repeat=3)
    model_combinations = list(model_combinations)
    top_ks = set()
    for report_path in dataset_root.rglob("retrieval_reports/*.json"):
        with report_path.open(encoding="utf-8") as handle:
            report = json.load(handle)
        if not isinstance(report, dict):
            raise ValueError(f"Expected a JSON object in {report_path}")
        top_k = report.get("top_k")
        if not isinstance(top_k, int) or isinstance(top_k, bool) or top_k < 1:
            continue
        if not any(
            _report_matches(report, summary, tree, retrieval, top_k)
            for summary, tree, retrieval in model_combinations
        ):
            continue
        if expected_total_examples is not None:
            overall = report.get("overall")
            if not isinstance(overall, dict):
                raise ValueError(f"Report is missing overall counts: {report_path}")
            total = _get_counts(overall, f"{report_path}: overall")[3]
            if total != expected_total_examples:
                continue
        top_ks.add(top_k)
    return sorted(top_ks)


def _get_counts(metrics: dict, label: str) -> tuple[int, int, int, int]:
    try:
        correct = int(metrics["correct"])
        misses = int(metrics["misses"])
        errors = int(metrics["errors"])
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"Invalid correct/misses/errors counts in {label}") from error
    total = int(metrics.get("total", correct + misses + errors))
    if min(correct, misses, errors, total) < 0:
        raise ValueError(f"Negative retrieval counts in {label}")
    if total != correct + misses + errors:
        raise ValueError(
            f"Inconsistent total in {label}: {total} != "
            f"{correct}+{misses}+{errors}"
        )
    return correct, misses, errors, total


def validate_sample_totals(selected: list[dict]) -> int:
    totals = {}
    for entry in selected:
        report = entry["report"]
        report_path = entry["path"]
        overall = report.get("overall")
        per_cwe = report.get("per_cwe")
        if not isinstance(overall, dict) or not isinstance(per_cwe, dict):
            raise ValueError(f"Report is missing overall/per_cwe counts: {report_path}")
        _, _, _, total = _get_counts(overall, f"{report_path}: overall")
        cwe_total = sum(
            _get_counts(metrics, f"{report_path}: {cwe_id}")[3]
            for cwe_id, metrics in per_cwe.items()
        )
        if cwe_total != total:
            raise ValueError(
                f"Per-CWE sample total ({cwe_total}) does not match overall "
                f"total ({total}) in {report_path}"
            )
        totals[report_path] = total

    if not totals:
        raise ValueError("No matching retrieval reports were found")
    distinct_totals = set(totals.values())
    if len(distinct_totals) != 1:
        details = "\n".join(f"  {path}: {total}" for path, total in totals.items())
        raise ValueError(
            "Selected reports have different total sample counts; refusing to "
            f"compare them:\n{details}"
        )
    return distinct_totals.pop()


def _tree_metrics(
    entry: dict,
    trees_root: Path,
    infer_missing_depth: bool = False,
) -> dict[str, dict[str, int | None]]:
    metrics_by_cwe: dict[str, dict[str, int | None]] = {}
    trees = entry["report"].get("trees")
    if not isinstance(trees, list) and not infer_missing_depth:
        raise ValueError(f"Report is missing its trees list: {entry['path']}")
    if trees is None:
        trees = []
    if not isinstance(trees, list):
        raise ValueError(f"Report has an invalid trees list: {entry['path']}")
    root = trees_root.resolve()
    tree_entries_by_cwe: dict[str, list[dict]] = {}
    for tree_entry in trees:
        if not isinstance(tree_entry, dict):
            raise ValueError(f"Malformed tree entry in {entry['path']}: {tree_entry}")
        cwe_id = tree_entry.get("cwe_id")
        if not cwe_id:
            raise ValueError(f"Malformed tree entry in {entry['path']}: {tree_entry}")
        tree_entries_by_cwe.setdefault(str(cwe_id), []).append(tree_entry)

    cwe_ids = set(entry["report"].get("per_cwe", {})) | set(tree_entries_by_cwe)
    if infer_missing_depth:
        for cwe_id in sorted(cwe_ids):
            cwe_entries = tree_entries_by_cwe.get(str(cwe_id), [])
            explicit_depth_entries = [
                tree_entry
                for tree_entry in cwe_entries
                if tree_entry.get("max_depth") is not None
            ]
            selected_entries = explicit_depth_entries or cwe_entries
            if not explicit_depth_entries:
                latest_tree = _latest_tree_for_cwe(entry, str(cwe_id), trees_root)
                if latest_tree is not None:
                    selected_entries = [{"cwe_id": cwe_id, "tree_file": latest_tree}]
                elif not cwe_entries:
                    raise FileNotFoundError(
                        f"No tree found for {cwe_id} under the model configuration "
                        f"used by {entry['path']}"
                    )
            for tree_entry in selected_entries:
                _add_tree_metrics(
                    metrics_by_cwe, tree_entry, entry, trees_root, root
                )
    else:
        for cwe_entries in tree_entries_by_cwe.values():
            for tree_entry in cwe_entries:
                _add_tree_metrics(
                    metrics_by_cwe, tree_entry, entry, trees_root, root
                )
    return metrics_by_cwe


def _latest_tree_for_cwe(
    entry: dict,
    cwe_id: str,
    trees_root: Path,
) -> Path | None:
    report = entry["report"]
    trees_dir = report.get("trees_dir")
    if trees_dir:
        configured_dir = Path(trees_dir)
        if not configured_dir.is_absolute():
            configured_dir = trees_root / configured_dir
        configured_dir = configured_dir.resolve()
        search_root = configured_dir.parent
    else:
        search_root = Path(entry["path"]).resolve().parent.parent.parent

    root = trees_root.resolve()
    try:
        search_root.relative_to(root)
    except ValueError as error:
        raise ValueError(
            f"Tree configuration directory is outside {root}: {search_root}"
        ) from error
    if not search_root.is_dir():
        return None

    prefix = f"{cwe_id}_".casefold()
    candidates = [
        path
        for path in search_root.rglob("tree.json")
        if path.parent.name.casefold() == cwe_id.casefold()
        or path.parent.name.casefold().startswith(prefix)
    ]
    if not candidates:
        return None

    def recency(path: Path) -> tuple[float, float]:
        match = re.fullmatch(
            rf"{re.escape(cwe_id)}_(\d+)", path.parent.name, re.IGNORECASE
        )
        timestamp = float(match.group(1)) if match else path.stat().st_mtime
        return timestamp, path.stat().st_mtime

    return max(candidates, key=recency)


def _add_tree_metrics(
    metrics_by_cwe: dict[str, dict[str, int | None]],
    tree_entry: dict,
    entry: dict,
    trees_root: Path,
    root: Path,
) -> None:
    cwe_id = tree_entry.get("cwe_id")
    tree_file = tree_entry.get("tree_file")
    if not cwe_id or not tree_file:
        raise ValueError(f"Malformed tree entry in {entry['path']}: {tree_entry}")
    path = Path(tree_file)
    if not path.is_absolute():
        path = trees_root / path
    path = path.resolve()
    try:
        path.relative_to(root)
    except ValueError as error:
        raise ValueError(f"Tree file is outside {root}: {path}") from error
    if not path.is_file():
        raise FileNotFoundError(f"Tree file listed in report does not exist: {path}")
    with path.open(encoding="utf-8") as handle:
        tree = json.load(handle)
    nodes = tree.get("nodes") if isinstance(tree, dict) else None
    if not isinstance(nodes, dict):
        raise ValueError(f"Tree has no nodes object: {path}")
    leaves = 0
    for node_id, node in nodes.items():
        if not isinstance(node, dict):
            raise ValueError(f"Tree node {node_id} is not an object: {path}")
        children = node.get("children")
        if not isinstance(children, list):
            raise ValueError(f"Tree node {node_id} has no children list: {path}")
        leaves += int(not children)

    max_depth = tree_entry.get("max_depth")
    if max_depth is None:
        max_depth = tree.get("max_depth")
    if max_depth is not None and (
        not isinstance(max_depth, int)
        or isinstance(max_depth, bool)
        or max_depth < 0
    ):
        raise ValueError(f"Tree has an invalid max_depth field: {path}")
    if max_depth is None:
        node_depths = [node.get("depth") for node in nodes.values()]
        if node_depths and all(
            isinstance(depth, int) and not isinstance(depth, bool) and depth >= 0
            for depth in node_depths
        ):
            max_depth = max(node_depths)
        else:
            root_id = tree.get("root")
            if root_id is not None:
                max_depth = _depth_from_children(root_id, nodes, path)
    cwe_id = str(cwe_id)
    metrics = metrics_by_cwe.setdefault(
        cwe_id, {"leaf_count": 0, "max_depth": None}
    )
    metrics["leaf_count"] += leaves
    if max_depth is not None:
        current_depth = metrics["max_depth"]
        metrics["max_depth"] = (
            max(current_depth, max_depth)
            if current_depth is not None
            else max_depth
        )


def _depth_from_children(root_id: str, nodes: dict, path: Path) -> int:
    if str(root_id) not in nodes:
        raise ValueError(f"Tree root {root_id} is missing from nodes: {path}")
    levels = [(str(root_id), 0)]
    seen = set()
    max_depth = 0
    while levels:
        node_id, depth = levels.pop()
        if node_id in seen:
            continue
        seen.add(node_id)
        max_depth = max(max_depth, depth)
        for child_id in nodes[node_id]["children"]:
            child_id = str(child_id)
            if child_id not in nodes:
                raise ValueError(f"Tree child {child_id} is missing from nodes: {path}")
            levels.append((child_id, depth + 1))
    return max_depth


def _holm_adjust(p_values: list[float]) -> list[float]:
    order = sorted(range(len(p_values)), key=p_values.__getitem__)
    adjusted = [1.0] * len(p_values)
    running_max = 0.0
    count = len(p_values)
    for rank, index in enumerate(order):
        running_max = max(running_max, (count - rank) * p_values[index])
        adjusted[index] = min(1.0, running_max)
    return adjusted


def analyze_cwe_deviations(entry: dict, alpha: float) -> list[dict]:
    report = entry["report"]
    per_cwe = report["per_cwe"]
    overall_correct, _, _, overall_total = _get_counts(
        report["overall"], f"{entry['path']}: overall"
    )
    rows = []
    for cwe_id, metrics in sorted(per_cwe.items()):
        correct, _, _, total = _get_counts(metrics, f"{entry['path']}: {cwe_id}")
        other_total = overall_total - total
        other_correct = overall_correct - correct
        if total == 0 or other_total == 0:
            continue
        odds_ratio, p_value = fisher_exact(
            [
                [correct, total - correct],
                [other_correct, other_total - other_correct],
            ],
            alternative="two-sided",
        )
        rows.append(
            {
                "summary": entry["summary"],
                "tree": entry["tree"],
                "retrieval": entry["retrieval"],
                "top_k": entry["top_k"],
                "cwe_id": cwe_id,
                "correct": correct,
                "total": total,
                "accuracy": correct / total,
                "rest_accuracy": other_correct / other_total,
                "odds_ratio": odds_ratio,
                "p_value": p_value,
            }
        )
    adjusted = _holm_adjust([row["p_value"] for row in rows])
    for row, p_adjusted in zip(rows, adjusted):
        row["p_adjusted"] = p_adjusted
        row["direction"] = (
            "above"
            if row["accuracy"] > row["rest_accuracy"]
            else "below"
            if row["accuracy"] < row["rest_accuracy"]
            else "equal"
        )
        row["significant"] = p_adjusted < alpha
    return rows


def _tree_factor_accuracy_values(
    entry: dict,
    tree_metrics: dict[str, dict[str, int | None]],
    factor: str,
) -> tuple[list[int], list[float]]:
    per_cwe = entry["report"]["per_cwe"]
    x_values = []
    y_values = []
    for cwe_id, metrics in per_cwe.items():
        tree_metric = tree_metrics.get(str(cwe_id))
        value = tree_metric.get(factor) if tree_metric is not None else None
        if value is None:
            continue
        correct, _, _, total = _get_counts(metrics, f"{entry['path']}: {cwe_id}")
        if total:
            x_values.append(value)
            y_values.append(correct / total)
    return x_values, y_values


def analyze_tree_factor_correlations(
    entry: dict, tree_metrics: dict[str, dict[str, int | None]]
) -> list[dict]:
    correlations = []
    for factor in ("leaf_count", "max_depth"):
        x_values, y_values = _tree_factor_accuracy_values(entry, tree_metrics, factor)
        pearson_r = pearson_p = spearman_rho = spearman_p = math.nan
        if (
            len(x_values) >= 3
            and len(set(x_values)) > 1
            and len(set(y_values)) > 1
        ):
            pearson = pearsonr(x_values, y_values)
            spearman = spearmanr(x_values, y_values)
            pearson_r, pearson_p = float(pearson.statistic), float(pearson.pvalue)
            spearman_rho, spearman_p = (
                float(spearman.statistic),
                float(spearman.pvalue),
            )
        correlations.append(
            {
                "factor": factor,
                "cwe_count": len(x_values),
                "pearson_r": pearson_r,
                "pearson_p": pearson_p,
                "spearman_rho": spearman_rho,
                "spearman_p": spearman_p,
            }
        )
    return correlations


def analyze_axis_effects(selected: list[dict]) -> list[dict]:
    expected = set(itertools.product(MODEL_OPTIONS, repeat=3))
    actual = {
        (entry["summary"], entry["tree"], entry["retrieval"]) for entry in selected
    }
    if actual != expected:
        return []

    axes = ("summary", "tree", "retrieval")
    effects = []
    for axis in axes:
        accuracies_by_cwe: dict[str, dict[int, list[int]]] = {}
        level_totals = [[0, 0], [0, 0]]
        for entry in selected:
            level = MODEL_OPTIONS.index(entry[axis])
            for cwe_id, metrics in entry["report"]["per_cwe"].items():
                correct, _, _, total = _get_counts(
                    metrics, f"{entry['path']}: {cwe_id}"
                )
                sums = accuracies_by_cwe.setdefault(
                    str(cwe_id), {0: [0, 0], 1: [0, 0]}
                )
                sums[level][0] += correct
                sums[level][1] += total
                level_totals[level][0] += correct
                level_totals[level][1] += total

        paired_differences = []
        for sums in accuracies_by_cwe.values():
            if sums[0][1] and sums[1][1]:
                paired_differences.append(
                    sums[1][0] / sums[1][1] - sums[0][0] / sums[0][1]
                )

        nonzero_differences = [
            difference for difference in paired_differences if difference != 0
        ]
        if len(nonzero_differences) >= 2:
            p_value = float(
                wilcoxon(
                    nonzero_differences,
                    alternative="two-sided",
                    method="auto",
                ).pvalue
            )
        else:
            p_value = 1.0
        low_correct, low_total = level_totals[0]
        high_correct, high_total = level_totals[1]
        effects.append(
            {
                "axis": axis,
                "top_k": selected[0]["top_k"],
                "reference_model": MODEL_OPTIONS[0],
                "comparison_model": MODEL_OPTIONS[1],
                "reference_accuracy": low_correct / low_total
                if low_total
                else math.nan,
                "comparison_accuracy": high_correct / high_total
                if high_total
                else math.nan,
                "difference": (
                    high_correct / high_total - low_correct / low_total
                    if low_total and high_total
                    else math.nan
                ),
                "paired_cwes": len(paired_differences),
                "p_value": p_value,
            }
        )
    for effect, p_adjusted in zip(
        effects, _holm_adjust([effect["p_value"] for effect in effects])
    ):
        effect["p_adjusted"] = p_adjusted
    return effects


def analyze_top_k_effects(selected: list[dict]) -> list[dict]:
    by_top_k: dict[int, list[dict]] = {}
    for entry in selected:
        by_top_k.setdefault(entry["top_k"], []).append(entry)
    top_ks = sorted(by_top_k)
    if len(top_ks) < 2:
        return []

    reference_k = top_ks[0]
    effects = []
    for comparison_k in top_ks[1:]:
        reference_entries = {
            (entry["summary"], entry["tree"], entry["retrieval"]): entry
            for entry in by_top_k[reference_k]
        }
        comparison_entries = {
            (entry["summary"], entry["tree"], entry["retrieval"]): entry
            for entry in by_top_k[comparison_k]
        }
        common_combinations = reference_entries.keys() & comparison_entries.keys()
        counts_by_cwe: dict[str, dict[int, list[int]]] = {}
        level_totals = {reference_k: [0, 0], comparison_k: [0, 0]}
        for combination in common_combinations:
            for top_k, entry in (
                (reference_k, reference_entries[combination]),
                (comparison_k, comparison_entries[combination]),
            ):
                for cwe_id, metrics in entry["report"]["per_cwe"].items():
                    correct, _, _, total = _get_counts(
                        metrics, f"{entry['path']}: {cwe_id}"
                    )
                    sums = counts_by_cwe.setdefault(
                        str(cwe_id),
                        {reference_k: [0, 0], comparison_k: [0, 0]},
                    )
                    sums[top_k][0] += correct
                    sums[top_k][1] += total
                    level_totals[top_k][0] += correct
                    level_totals[top_k][1] += total

        paired_differences = [
            sums[comparison_k][0] / sums[comparison_k][1]
            - sums[reference_k][0] / sums[reference_k][1]
            for sums in counts_by_cwe.values()
            if sums[reference_k][1] and sums[comparison_k][1]
        ]
        nonzero_differences = [
            difference for difference in paired_differences if difference != 0
        ]
        if len(nonzero_differences) >= 2:
            p_value = float(
                wilcoxon(
                    nonzero_differences,
                    alternative="two-sided",
                    method="auto",
                ).pvalue
            )
        else:
            p_value = 1.0
        reference_correct, reference_total = level_totals[reference_k]
        comparison_correct, comparison_total = level_totals[comparison_k]
        reference_accuracy = (
            reference_correct / reference_total if reference_total else math.nan
        )
        comparison_accuracy = (
            comparison_correct / comparison_total if comparison_total else math.nan
        )
        effects.append(
            {
                "reference_top_k": reference_k,
                "comparison_top_k": comparison_k,
                "reference_accuracy": reference_accuracy,
                "comparison_accuracy": comparison_accuracy,
                "difference": comparison_accuracy - reference_accuracy,
                "paired_cwes": len(paired_differences),
                "paired_model_combinations": len(common_combinations),
                "p_value": p_value,
            }
        )
    for effect, p_adjusted in zip(
        effects, _holm_adjust([effect["p_value"] for effect in effects])
    ):
        effect["p_adjusted"] = p_adjusted
    return effects


def _write_csv(path: Path, rows: list[dict], fieldnames: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def _save_tree_factor_plots(
    output_dir: Path,
    selected: list[dict],
    metrics_by_report: list[dict[str, dict[str, int | None]]],
) -> list[dict]:
    top_ks = list(dict.fromkeys(entry["top_k"] for entry in selected))
    color_by_k = {
        top_k: plt.get_cmap("tab10")(index % 10)
        for index, top_k in enumerate(top_ks)
    }
    correlation_rows = []
    for factor, title, filename, x_label in (
        (
            "leaf_count",
            "Leaf count vs. per-CWE retrieval accuracy",
            "leaf_count_vs_cwe_accuracy.png",
            "Tree leaf count",
        ),
        (
            "max_depth",
            "Tree max depth vs. per-CWE retrieval accuracy",
            "tree_max_depth_vs_cwe_accuracy.png",
            "Tree max depth",
        ),
    ):
        fig, ax = plt.subplots(figsize=(9, 6))
        for entry, tree_metrics in zip(selected, metrics_by_report):
            correlation = next(
                row
                for row in analyze_tree_factor_correlations(entry, tree_metrics)
                if row["factor"] == factor
            )
            x_values, y_values = _tree_factor_accuracy_values(
                entry, tree_metrics, factor
            )
            label = (
                f"k={entry['top_k']} {entry['summary'][0]}→"
                f"{entry['tree'][0]}→{entry['retrieval'][0]}"
            )
            ax.scatter(
                x_values,
                y_values,
                alpha=0.65,
                color=color_by_k[entry["top_k"]],
                label=label,
            )
            correlation_rows.append(
                {
                    "summary_provider": entry["summary"][0],
                    "summary_model": entry["summary"][1],
                    "tree_provider": entry["tree"][0],
                    "tree_model": entry["tree"][1],
                    "retrieval_provider": entry["retrieval"][0],
                    "retrieval_model": entry["retrieval"][1],
                    "top_k": entry["top_k"],
                    **correlation,
                }
            )
        ax.set_xlabel(x_label)
        ax.set_ylabel("Per-CWE accuracy")
        ax.set_ylim(-0.05, 1.05)
        ax.set_title(title)
        ax.grid(alpha=0.25)
        if selected:
            ax.legend(fontsize=7, loc="best")
        fig.tight_layout()
        fig.savefig(output_dir / filename, dpi=160)
        plt.close(fig)
    return correlation_rows


def _save_plots(
    output_dir: Path,
    selected: list[dict],
    metrics_by_report: list[dict[str, dict[str, int | None]]],
    axis_effects: list[dict],
) -> tuple[list[dict], list[dict]]:
    summary_rows = []
    for entry in selected:
        correct, misses, errors, total = _get_counts(
            entry["report"]["overall"], f"{entry['path']}: overall"
        )
        summary_rows.append(
            {
                "summary_provider": entry["summary"][0],
                "summary_model": entry["summary"][1],
                "tree_provider": entry["tree"][0],
                "tree_model": entry["tree"][1],
                "retrieval_provider": entry["retrieval"][0],
                "retrieval_model": entry["retrieval"][1],
                "top_k": entry["top_k"],
                "run_id": entry["run_id"],
                "report": str(entry["path"]),
                "correct": correct,
                "misses": misses,
                "errors": errors,
                "total": total,
                "accuracy": correct / total if total else math.nan,
            }
        )

    top_ks = sorted({row["top_k"] for row in summary_rows})
    combinations = list(
        dict.fromkeys(
            (row["summary_provider"], row["summary_model"],
             row["tree_provider"], row["tree_model"],
             row["retrieval_provider"], row["retrieval_model"])
            for row in summary_rows
        )
    )
    combination_labels = [
        f"S:{combination[0]}/{combination[1]}\n"
        f"T:{combination[2]}/{combination[3]}\n"
        f"R:{combination[4]}/{combination[5]}"
        for combination in combinations
    ]
    row_by_key = {
        (
            row["top_k"],
            row["summary_provider"],
            row["summary_model"],
            row["tree_provider"],
            row["tree_model"],
            row["retrieval_provider"],
            row["retrieval_model"],
        ): row
        for row in summary_rows
    }
    color_by_k = {
        top_k: plt.get_cmap("tab10")(index % 10)
        for index, top_k in enumerate(top_ks)
    }
    positions = list(range(len(combinations)))
    width = 0.8 / len(top_ks)
    fig, ax = plt.subplots(figsize=(max(10, len(combinations) * 1.5), 6))
    for k_index, top_k in enumerate(top_ks):
        accuracies = []
        for combination in combinations:
            row = row_by_key.get((top_k, *combination))
            accuracies.append(row["accuracy"] if row is not None else math.nan)
        offset = (k_index - (len(top_ks) - 1) / 2) * width
        bars = ax.bar(
            [position + offset for position in positions],
            accuracies,
            width,
            color=color_by_k[top_k],
            label=f"k={top_k}",
        )
        for bar, accuracy in zip(bars, accuracies):
            if not math.isnan(accuracy):
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height() + 0.01,
                    f"{accuracy:.1%}",
                    ha="center",
                    va="bottom",
                    fontsize=7,
                    rotation=90,
                )
    ax.set_xticks(positions, combination_labels, rotation=35, ha="right", fontsize=8)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Accuracy")
    ax.set_title("Retrieval accuracy by model combination and k")
    ax.grid(axis="y", alpha=0.2)
    ax.legend(title="Retrieval top-k")
    fig.tight_layout()
    fig.savefig(output_dir / "accuracy_by_model_combination.png", dpi=160)
    plt.close(fig)

    accuracy_by_k = {
        top_k: [0, 0] for top_k in top_ks
    }
    for row in summary_rows:
        accuracy_by_k[row["top_k"]][0] += row["correct"]
        accuracy_by_k[row["top_k"]][1] += row["total"]
    fig, ax = plt.subplots(figsize=(max(6, len(top_ks) * 1.2), 5))
    overall_accuracies = [
        correct / total if total else math.nan
        for correct, total in (accuracy_by_k[top_k] for top_k in top_ks)
    ]
    bars = ax.bar(
        [str(top_k) for top_k in top_ks],
        overall_accuracies,
        color=[color_by_k[top_k] for top_k in top_ks],
    )
    for bar, accuracy in zip(bars, overall_accuracies):
        if not math.isnan(accuracy):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + 0.01,
                f"{accuracy:.1%}",
                ha="center",
                va="bottom",
            )
    ax.set_ylim(0, 1.05)
    ax.set_xlabel("Retrieval top-k")
    ax.set_ylabel("Overall accuracy")
    ax.set_title("Aggregate retrieval accuracy by k")
    ax.grid(axis="y", alpha=0.2)
    fig.tight_layout()
    fig.savefig(output_dir / "accuracy_by_top_k.png", dpi=160)
    plt.close(fig)

    correlation_rows = _save_tree_factor_plots(
        output_dir, selected, metrics_by_report
    )

    if axis_effects:
        axes = list(dict.fromkeys(effect["axis"] for effect in axis_effects))
        width = 0.8 / len(top_ks)
        fig, ax = plt.subplots(figsize=(max(7, len(axes) * 1.5), 5))
        for k_index, top_k in enumerate(top_ks):
            effects_for_k = {
                effect["axis"]: effect
                for effect in axis_effects
                if effect["top_k"] == top_k
            }
            offset = (k_index - (len(top_ks) - 1) / 2) * width
            bars = ax.bar(
                [index + offset for index in range(len(axes))],
                [
                    effects_for_k[axis]["difference"] * 100
                    if axis in effects_for_k
                    else math.nan
                    for axis in axes
                ],
                width,
                color=color_by_k[top_k],
                label=f"k={top_k}",
            )
            for bar, axis in zip(bars, axes):
                effect = effects_for_k.get(axis)
                if effect is not None:
                    ax.text(
                        bar.get_x() + bar.get_width() / 2,
                        bar.get_height(),
                        f"p={effect['p_adjusted']:.3g}",
                        ha="center",
                        va="bottom" if bar.get_height() >= 0 else "top",
                        fontsize=7,
                        rotation=90,
                    )
        ax.set_xticks(range(len(axes)), axes)
        ax.axhline(0, color="black", linewidth=0.8)
        ax.set_ylabel("Accuracy difference (comparison minus reference, pp)")
        ax.set_title("Marginal model-axis effects by k")
        ax.grid(axis="y", alpha=0.25)
        ax.legend(title="Retrieval top-k")
        fig.tight_layout()
        fig.savefig(output_dir / "model_axis_effects.png", dpi=160)
        plt.close(fig)
    return summary_rows, correlation_rows


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    analysis_target = parser.add_mutually_exclusive_group(required=True)
    analysis_target.add_argument(
        "--dataset",
        help="Dataset directory under mining/trees (for example: primevul_train).",
    )
    analysis_target.add_argument(
        "--report-file",
        "--report-files",
        dest="report_files",
        type=Path,
        nargs="+",
        help=(
            "Analyze one report or compare multiple report JSON files in shared "
            "plots (for example, reports with different top-k values)."
        ),
    )
    parser.add_argument(
        "--trees-root",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "mining" / "trees",
        help="Root containing dataset tree directories.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        help=(
            "Output directory (default depends on the selected analysis mode)."
        ),
    )
    parser.add_argument(
        "--top-k",
        type=int,
        nargs="+",
        help=(
            "One or more retrieval top-k values to compare "
            "(default: discover all matching report values)."
        ),
    )
    parser.add_argument(
        "--expected-total-examples",
        type=int,
        help="Only select reports containing this many total examples.",
    )
    parser.add_argument(
        "--infer-missing-depth",
        action="store_true",
        help=(
            "For a CWE without an explicit depth in its report entry, use the "
            "latest tree under the report's model configuration and derive its depth."
        ),
    )
    parser.add_argument(
        "--alpha",
        type=float,
        default=0.05,
        help="Significance threshold after multiple-testing correction (default: 0.05).",
    )
    return parser.parse_args()


def analyze_single_report(
    report_path: Path,
    trees_root: Path,
    output_dir: Path,
    alpha: float,
    infer_missing_depth: bool = False,
) -> None:
    with report_path.open(encoding="utf-8") as handle:
        report = json.load(handle)
    if not isinstance(report, dict):
        raise ValueError(f"Expected a JSON object in {report_path}")

    entry = {
        "summary": (
            report.get("summary_provider", "unknown"),
            report.get("summary_model", "unknown"),
        ),
        "tree": (
            report.get("tree_provider", "unknown"),
            report.get("tree_model", "unknown"),
        ),
        "retrieval": (
            report.get("retrieval_provider", report.get("provider", "unknown")),
            report.get("retrieval_model", report.get("model", "unknown")),
        ),
        "top_k": report.get("top_k", "unknown"),
        "path": report_path,
        "run_id": report_path.parent.parent.name,
        "report": report,
    }
    total_samples = validate_sample_totals([entry])
    tree_metrics = _tree_metrics(entry, trees_root, infer_missing_depth)

    accuracy_rows = []
    for cwe_id, metrics in sorted(report["per_cwe"].items()):
        correct, _, _, total = _get_counts(metrics, f"{report_path}: {cwe_id}")
        cwe_tree_metrics = tree_metrics.get(str(cwe_id), {})
        max_depth = cwe_tree_metrics.get("max_depth")
        accuracy_rows.append(
            {
                "cwe_id": cwe_id,
                "correct": correct,
                "total": total,
                "accuracy": correct / total if total else math.nan,
                "leaf_count": cwe_tree_metrics.get("leaf_count", ""),
                "max_depth": max_depth if max_depth is not None else "",
            }
        )
    deviations = analyze_cwe_deviations(entry, alpha)
    output_dir.mkdir(parents=True, exist_ok=True)
    correlations = _save_tree_factor_plots(
        output_dir, [entry], [tree_metrics]
    )
    _write_csv(
        output_dir / "per_cwe_accuracy.csv",
        accuracy_rows,
        ["cwe_id", "correct", "total", "accuracy", "leaf_count", "max_depth"],
    )
    _write_csv(
        output_dir / "cwe_deviations.csv",
        deviations,
        [
            "summary",
            "tree",
            "retrieval",
            "top_k",
            "cwe_id",
            "correct",
            "total",
            "accuracy",
            "rest_accuracy",
            "odds_ratio",
            "p_value",
            "p_adjusted",
            "direction",
            "significant",
        ],
    )
    _write_csv(
        output_dir / "tree_factor_correlations.csv",
        correlations,
        [
            "summary_provider",
            "summary_model",
            "tree_provider",
            "tree_model",
            "retrieval_provider",
            "retrieval_model",
            "top_k",
            "factor",
            "cwe_count",
            "pearson_r",
            "pearson_p",
            "spearman_rho",
            "spearman_p",
        ],
    )

    print(f"Validated {total_samples} total samples in {report_path}.")
    print("\nPer-CWE accuracy (misses and errors count as incorrect):")
    for row in accuracy_rows:
        print(
            f"  {row['cwe_id']}: {row['accuracy']:.1%} "
            f"({row['correct']}/{row['total']}); "
            f"leaf count={row['leaf_count'] if row['leaf_count'] != '' else 'unavailable'}; "
            f"max depth={row['max_depth'] if row['max_depth'] != '' else 'unavailable'}"
        )
    print("\nSignificant per-CWE outliers from the other-CWE average:")
    significant = [row for row in deviations if row["significant"]]
    if not significant:
        print("  None at the selected significance threshold.")
    for row in significant:
        print(
            f"  {row['cwe_id']} {row['direction']} average: "
            f"{row['accuracy']:.1%} vs {row['rest_accuracy']:.1%}; "
            f"Holm-adjusted Fisher p={row['p_adjusted']:.3g}"
        )
    print("\nTree-factor correlations:")
    for correlation in correlations:
        print(
            f"  {correlation['factor']}: "
            f"Pearson r={correlation['pearson_r']:.3g} "
            f"(p={correlation['pearson_p']:.3g}), "
            f"Spearman ρ={correlation['spearman_rho']:.3g} "
            f"(p={correlation['spearman_p']:.3g}), "
            f"n_CWE={correlation['cwe_count']}"
        )
    print(f"\nPer-CWE results saved to {output_dir}")


def analyze_multiple_reports(
    report_paths: list[Path],
    trees_root: Path,
    output_dir: Path,
    alpha: float,
    infer_missing_depth: bool = False,
) -> None:
    selected = []
    seen_combinations = set()
    for report_path in report_paths:
        with report_path.open(encoding="utf-8") as handle:
            report = json.load(handle)
        if not isinstance(report, dict):
            raise ValueError(f"Expected a JSON object in {report_path}")
        top_k = report.get("top_k")
        if not isinstance(top_k, int) or isinstance(top_k, bool) or top_k < 1:
            raise ValueError(f"Report has an invalid top_k value: {report_path}")
        entry = {
            "summary": (
                report.get("summary_provider", "unknown"),
                report.get("summary_model", "unknown"),
            ),
            "tree": (
                report.get("tree_provider", "unknown"),
                report.get("tree_model", "unknown"),
            ),
            "retrieval": (
                report.get("retrieval_provider", report.get("provider", "unknown")),
                report.get("retrieval_model", report.get("model", "unknown")),
            ),
            "top_k": top_k,
            "path": report_path,
            "run_id": report_path.parent.parent.name,
            "report": report,
        }
        combination = (
            top_k,
            entry["summary"],
            entry["tree"],
            entry["retrieval"],
        )
        if combination in seen_combinations:
            raise ValueError(
                f"Multiple reports were provided for the same top-k/model "
                f"combination: {report_path}"
            )
        seen_combinations.add(combination)
        selected.append(entry)

    total_samples = validate_sample_totals(selected)
    metrics_by_report = [
        _tree_metrics(entry, trees_root, infer_missing_depth)
        for entry in selected
    ]
    deviations = [
        deviation
        for entry in selected
        for deviation in analyze_cwe_deviations(entry, alpha)
    ]
    top_ks = sorted({entry["top_k"] for entry in selected})
    axis_effects = [
        effect
        for top_k in top_ks
        for effect in analyze_axis_effects(
            [entry for entry in selected if entry["top_k"] == top_k]
        )
    ]
    top_k_effects = analyze_top_k_effects(selected)
    output_dir.mkdir(parents=True, exist_ok=True)
    summary_rows, correlation_rows = _save_plots(
        output_dir, selected, metrics_by_report, axis_effects
    )
    _write_csv(
        output_dir / "model_comparison.csv",
        summary_rows,
        list(summary_rows[0]),
    )
    _write_csv(
        output_dir / "tree_factor_correlations.csv",
        correlation_rows,
        list(correlation_rows[0]),
    )
    _write_csv(
        output_dir / "cwe_deviations.csv",
        deviations,
        [
            "summary",
            "tree",
            "retrieval",
            "top_k",
            "cwe_id",
            "correct",
            "total",
            "accuracy",
            "rest_accuracy",
            "odds_ratio",
            "p_value",
            "p_adjusted",
            "direction",
            "significant",
        ],
    )
    accuracy_rows = []
    for entry, tree_metrics in zip(selected, metrics_by_report):
        for cwe_id, metrics in sorted(entry["report"]["per_cwe"].items()):
            correct, _, _, total = _get_counts(
                metrics, f"{entry['path']}: {cwe_id}"
            )
            tree_values = tree_metrics.get(str(cwe_id), {})
            accuracy_rows.append(
                {
                    "report": str(entry["path"]),
                    "top_k": entry["top_k"],
                    "cwe_id": cwe_id,
                    "correct": correct,
                    "total": total,
                    "accuracy": correct / total if total else math.nan,
                    "leaf_count": tree_values.get("leaf_count", ""),
                    "max_depth": (
                        tree_values.get("max_depth")
                        if tree_values.get("max_depth") is not None
                        else ""
                    ),
                }
            )
    _write_csv(
        output_dir / "per_cwe_accuracy.csv",
        accuracy_rows,
        [
            "report",
            "top_k",
            "cwe_id",
            "correct",
            "total",
            "accuracy",
            "leaf_count",
            "max_depth",
        ],
    )
    if axis_effects:
        _write_csv(
            output_dir / "model_axis_effects.csv",
            axis_effects,
            [
                "axis",
                "top_k",
                "reference_model",
                "comparison_model",
                "reference_accuracy",
                "comparison_accuracy",
                "difference",
                "paired_cwes",
                "p_value",
                "p_adjusted",
            ],
        )
    if top_k_effects:
        _write_csv(
            output_dir / "top_k_effects.csv",
            top_k_effects,
            [
                "reference_top_k",
                "comparison_top_k",
                "reference_accuracy",
                "comparison_accuracy",
                "difference",
                "paired_cwes",
                "paired_model_combinations",
                "p_value",
                "p_adjusted",
            ],
        )
    print(
        f"Validated {total_samples} total samples in each of "
        f"{len(selected)} selected reports."
    )
    print(f"Plots and CSV results saved to {output_dir}")


def main() -> int:
    args = parse_args()
    if args.top_k and any(top_k < 1 for top_k in args.top_k):
        raise ValueError("Every --top-k value must be at least 1")
    if args.top_k and len(set(args.top_k)) != len(args.top_k):
        raise ValueError("--top-k values must be unique")
    if args.expected_total_examples is not None and args.expected_total_examples < 1:
        raise ValueError("--expected-total-examples must be at least 1")
    if not 0 < args.alpha < 1:
        raise ValueError("--alpha must be between 0 and 1")

    if args.report_files:
        if args.top_k or args.expected_total_examples is not None:
            raise ValueError(
                "--top-k and --expected-total-examples apply only to --dataset mode"
            )
        if len(args.report_files) == 1:
            report_path = args.report_files[0]
            output_dir = args.output_dir or (
                Path(__file__).resolve().parents[1]
                / "retrieval_analysis"
                / f"{report_path.stem}_per_cwe"
            )
            analyze_single_report(
                report_path,
                args.trees_root,
                output_dir,
                args.alpha,
                args.infer_missing_depth,
            )
        else:
            report_stems = "_".join(path.stem for path in args.report_files)
            output_dir = args.output_dir or (
                Path(__file__).resolve().parents[1]
                / "retrieval_analysis"
                / f"{report_stems}_comparison"
            )
            analyze_multiple_reports(
                args.report_files,
                args.trees_root,
                output_dir,
                args.alpha,
                args.infer_missing_depth,
            )
        return 0

    top_ks = args.top_k or discover_top_k_values(
        args.trees_root,
        args.dataset,
        expected_total_examples=args.expected_total_examples,
    )
    if not top_ks:
        raise ValueError("No matching retrieval reports were found for any top-k value")

    selected = []
    missing_by_k = {}
    totals_by_k = {}
    for top_k in top_ks:
        selected_for_k, missing = select_latest_reports(
            args.trees_root,
            args.dataset,
            top_k=top_k,
            expected_total_examples=args.expected_total_examples,
        )
        if selected_for_k:
            totals_by_k[top_k] = validate_sample_totals(selected_for_k)
        selected.extend(selected_for_k)
        if missing:
            missing_by_k[top_k] = len(missing)
    if not selected:
        validate_sample_totals(selected)
    if len(set(totals_by_k.values())) > 1:
        details = ", ".join(
            f"k={top_k}: {total}" for top_k, total in sorted(totals_by_k.items())
        )
        raise ValueError(
            "Selected top-k reports have different total sample counts; "
            f"cannot compare k values ({details})"
        )
    if missing_by_k:
        total_filter = (
            f" and total examples={args.expected_total_examples}"
            if args.expected_total_examples is not None
            else ""
        )
        for top_k, missing_count in sorted(missing_by_k.items()):
            print(
                f"Warning: found {8 - missing_count}/8 model combinations for "
                f"top-k={top_k}{total_filter}; missing combinations will not "
                "be compared."
            )
    total_samples = next(iter(totals_by_k.values()))
    print(
        f"Validated {total_samples} total samples in each of "
        f"{len(selected)} selected reports."
    )

    metrics_by_report = [
        _tree_metrics(entry, args.trees_root, args.infer_missing_depth)
        for entry in selected
    ]
    deviations = []
    axis_effects = []
    for top_k in top_ks:
        selected_for_k = [entry for entry in selected if entry["top_k"] == top_k]
        for entry in selected_for_k:
            deviations.extend(analyze_cwe_deviations(entry, args.alpha))
        axis_effects.extend(analyze_axis_effects(selected_for_k))
    top_k_effects = analyze_top_k_effects(selected)
    output_dir = args.output_dir or (
        Path(__file__).resolve().parents[1]
        / "retrieval_analysis"
        / (
            f"{args.dataset}_top_k_{'_'.join(map(str, top_ks))}"
            + (
                f"_total_{args.expected_total_examples}"
                if args.expected_total_examples is not None
                else ""
            )
        )
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    summary_rows, correlation_rows = _save_plots(
        output_dir, selected, metrics_by_report, axis_effects
    )

    _write_csv(
        output_dir / "model_comparison.csv",
        summary_rows,
        list(summary_rows[0]),
    )
    _write_csv(
        output_dir / "tree_factor_correlations.csv",
        correlation_rows,
        list(correlation_rows[0]),
    )
    _write_csv(
        output_dir / "cwe_deviations.csv",
        deviations,
        [
            "summary",
            "tree",
            "retrieval",
            "top_k",
            "cwe_id",
            "correct",
            "total",
            "accuracy",
            "rest_accuracy",
            "odds_ratio",
            "p_value",
            "p_adjusted",
            "direction",
            "significant",
        ],
    )
    if axis_effects:
        _write_csv(
            output_dir / "model_axis_effects.csv",
            axis_effects,
            [
                "axis",
                "top_k",
                "reference_model",
                "comparison_model",
                "reference_accuracy",
                "comparison_accuracy",
                "difference",
                "paired_cwes",
                "p_value",
                "p_adjusted",
            ],
        )
    if top_k_effects:
        _write_csv(
            output_dir / "top_k_effects.csv",
            top_k_effects,
            [
                "reference_top_k",
                "comparison_top_k",
                "reference_accuracy",
                "comparison_accuracy",
                "difference",
                "paired_cwes",
                "paired_model_combinations",
                "p_value",
                "p_adjusted",
            ],
        )

    print("\nAccuracy ranking (misses and errors both count as incorrect):")
    for rank, row in enumerate(
        sorted(summary_rows, key=lambda item: item["accuracy"], reverse=True), 1
    ):
        print(
            f"{rank:>2}. {row['accuracy']:.1%} "
            f"({row['correct']}/{row['total']}, k={row['top_k']}) — "
            f"S {row['summary_provider']}/{row['summary_model']}; "
            f"T {row['tree_provider']}/{row['tree_model']}; "
            f"R {row['retrieval_provider']}/{row['retrieval_model']}"
        )

    print("\nTree-factor correlations by model combination:")
    for row in correlation_rows:
        print(
            f"{row['factor']} | "
            f"{row['summary_provider']}/{row['summary_model']} → "
            f"{row['tree_provider']}/{row['tree_model']} → "
            f"{row['retrieval_provider']}/{row['retrieval_model']}: "
            f"Pearson r={row['pearson_r']:.3g} (p={row['pearson_p']:.3g}), "
            f"Spearman ρ={row['spearman_rho']:.3g} "
            f"(p={row['spearman_p']:.3g}), n_CWE={row['cwe_count']}"
        )

    print("\nSignificant per-CWE deviations from the other-CWE average:")
    significant = [row for row in deviations if row["significant"]]
    if not significant:
        print("  None at the selected significance threshold.")
    for row in significant:
        print(
            f"  {row['cwe_id']} {row['direction']} average: "
            f"{row['accuracy']:.1%} vs {row['rest_accuracy']:.1%}; "
            f"Holm-adjusted Fisher p={row['p_adjusted']:.3g} "
            f"({row['summary'][0]}/{row['summary'][1]}, "
            f"{row['tree'][0]}/{row['tree'][1]}, "
            f"{row['retrieval'][0]}/{row['retrieval'][1]})"
        )

    if axis_effects:
        print(
            "\nModel-axis effects by k "
            "(paired per-CWE Wilcoxon tests; Holm-adjusted):"
        )
        for effect in axis_effects:
            significance = (
                "significant" if effect["p_adjusted"] < args.alpha else "not significant"
            )
            print(
                f"  k={effect['top_k']} {effect['axis']}: "
                f"{effect['reference_accuracy']:.1%} "
                f"({effect['reference_model'][0]}/{effect['reference_model'][1]}) → "
                f"{effect['comparison_accuracy']:.1%} "
                f"({effect['comparison_model'][0]}/{effect['comparison_model'][1]}), "
                f"Δ={effect['difference']:+.1%}, "
                f"Holm p={effect['p_adjusted']:.3g} ({significance}; "
                f"{effect['paired_cwes']} paired CWEs)"
            )
    else:
        print(
            "\nModel-axis significance tests were skipped because the complete "
            "2×2×2 model combination design is not available."
        )

    if top_k_effects:
        print("\nTop-k effects (paired per-CWE Wilcoxon tests; Holm-adjusted):")
        for effect in top_k_effects:
            significance = (
                "significant" if effect["p_adjusted"] < args.alpha else "not significant"
            )
            print(
                f"  k={effect['reference_top_k']} → k={effect['comparison_top_k']}: "
                f"{effect['reference_accuracy']:.1%} → "
                f"{effect['comparison_accuracy']:.1%}, "
                f"Δ={effect['difference']:+.1%}, "
                f"Holm p={effect['p_adjusted']:.3g} ({significance}; "
                f"{effect['paired_cwes']} paired CWEs across "
                f"{effect['paired_model_combinations']} model combinations)"
            )

    print(f"\nPlots and CSV results saved to {output_dir}")
    print(
        "Note: significance tests use aggregate report counts. The reports do not "
        "contain per-query outcomes, so tests cannot account for repeated "
        "predictions on the same samples across configurations."
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        raise SystemExit(2) from error
