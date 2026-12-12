#!/usr/bin/env python3
"""Check whether retrieval returns the CVE node for each node's vulnerable code."""

import argparse
import hashlib
import json
import re
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from dotenv import load_dotenv
from vulnrepair.naming import safe_model_name
from vulnrepair.retrieval import GuidanceRetriever, RetrievalQuery

load_dotenv()

_CWE_PATTERN = re.compile(r"CWE-\d+", re.IGNORECASE)
_TIMESTAMPED_CWE_DIRECTORY_PATTERN = re.compile(
    r"^(CWE-\d+)_(\d{10}|\d{8}_\d{6})$", re.IGNORECASE
)
_CACHE_TIMESTAMP_PATTERN = re.compile(r"^\d{8}_\d{6}(?:_\d+)?$")


def evaluate_retrieval_result(
    result, expected_cve: str, expected_node_id: str, tree: dict
):
    from retrieval.retrieve_guidance import retrieve_subtree

    nodes_by_id = {node["node_id"]: node for node in tree["nodes"].values()}
    matched_node_ids = []
    if result.matched_node_id:
        matched_node_ids.append(str(result.matched_node_id))
    matched_node_ids.extend(
        str(match.node_id)
        for match in result.matches
        if match.node_id and str(match.node_id) not in matched_node_ids
    )
    correct_cve_returned = any(
        str(nodes_by_id[node_id].get("cve_id")) == expected_cve
        for node_id in matched_node_ids
        if node_id in nodes_by_id and nodes_by_id[node_id].get("cve_id")
    )
    returned_nodes = []
    for node_id in matched_node_ids:
        returned_nodes.extend(retrieve_subtree(node_id, tree))
    returned_node_ids = {node["node_id"] for node in returned_nodes}
    expected_node_in_path = expected_node_id in returned_node_ids
    return correct_cve_returned, expected_node_in_path, returned_node_ids


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--trees-dir",
        type=Path,
        required=True,
        help=(
            "Directory containing CWE-{id}_{timestamp} tree directories; "
            "only the newest directory per CWE is checked"
        ),
    )
    parser.add_argument(
        "--provider",
        "--retrieval-provider",
        choices=("openai", "ollama"),
        required=True,
        dest="provider",
        help="Retrieval LLM provider",
    )
    parser.add_argument(
        "--model",
        "--retrieval-model",
        required=True,
        dest="model",
        help="Retrieval model name",
    )
    parser.add_argument(
        "--tree-provider",
        choices=("openai", "ollama"),
        help="Provider used to build the selected tree",
    )
    parser.add_argument(
        "--tree-model",
        help="Model used to build the selected tree",
    )
    parser.add_argument(
        "--summary-provider",
        choices=("openai", "ollama"),
        help="Provider used to generate the summaries used to build this tree",
    )
    parser.add_argument(
        "--summary-model",
        help="Model used to generate the summaries used to build this tree",
    )
    parser.add_argument(
        "--run-start",
        type=float,
        default=None,
        help=(
            "Unix timestamp recorded before the pipeline started; "
            "only CWE tree directories created at or after this time are checked"
        ),
    )
    parser.add_argument(
        "--top-k",
        type=int,
        default=1,
        help="Number of top-k results to return",
    )
    cache_options = parser.add_mutually_exclusive_group()
    cache_options.add_argument(
        "--cache",
        action="store_true",
        help=(
            "Use a persistent cache directory shared by the same model "
            "configuration, with one CSV per CWE"
        ),
    )
    cache_options.add_argument(
        "--cache-path",
        type=Path,
        help=(
            "Persistent CSV cache path; with multiple trees, a separate cache "
            "file is created for each tree"
        ),
    )
    parser.add_argument("--description", help="Optional CWE description")
    parser.add_argument(
        "--report",
        type=Path,
        help="JSON report path (default: <trees-dir>/retrieval_report.json)",
    )
    return parser.parse_args()


def _empty_metrics() -> dict[str, int]:
    return {"correct": 0, "misses": 0, "errors": 0, "trees": 0}


def _metrics_with_accuracy(metrics: dict[str, int]) -> dict:
    total = metrics["correct"] + metrics["misses"] + metrics["errors"]
    return {
        **metrics,
        "total": total,
        "accuracy": metrics["correct"] / total if total else None,
    }


def _record_error(
    metrics: dict[str, int],
    failures: list[dict],
    tree_file: Path,
    cwe_id: str,
    error: Exception | str,
    node_id: str | None = None,
    cve_id: str | None = None,
) -> None:
    metrics["errors"] += 1
    failure = {
        "status": "error",
        "cwe_id": cwe_id,
        "tree_file": str(tree_file),
        "node_id": node_id,
        "cve_id": cve_id,
        "error": str(error),
    }
    failures.append(failure)
    node_label = f" node={node_id}" if node_id else ""
    print(f"ERROR {cwe_id} {tree_file}{node_label}: {error}")


def run_retrieval_checks(
    tree: dict,
    cve_nodes: list[dict],
    retriever: GuidanceRetriever,
    cwe_id: str,
    description: str | None,
    cache_path: str,
    tree_file: Path | str = "<tree>",
    top_k: int = 1,
) -> dict:
    nodes = tree.get("nodes")
    if not isinstance(nodes, dict):
        raise ValueError("Tree must contain a 'nodes' object")
    nodes_by_id = {node["node_id"]: node for node in nodes.values()}
    metrics = _empty_metrics()
    failures = []

    for node in cve_nodes:
        cve_id = str(node["cve_id"])
        node_id = str(node["node_id"])
        query = RetrievalQuery(
            vulnerable_code=node["vulnerable_code"],
            cwe_id=cwe_id,
            cve_id=cve_id,
            description=description,
            tree=tree,
            cache_path=cache_path,
            top_k=top_k,
        )
        print(f"Calling GuidanceRetriever.retrieve for {cve_id} (node {node_id})")
        try:
            result = retriever.retrieve(query)
            correct_cve_returned, expected_node_in_path, returned_node_ids = (
                evaluate_retrieval_result(result, cve_id, node_id, tree)
            )
        except Exception as error:
            _record_error(
                metrics,
                failures,
                Path(tree_file),
                cwe_id,
                error,
                node_id=node_id,
                cve_id=cve_id,
            )
            continue

        matched = correct_cve_returned or expected_node_in_path
        matched_node = nodes_by_id.get(result.matched_node_id)
        matched_node_ids = [result.matched_node_id] + [
            match.node_id
            for match in result.matches
            if match.node_id and match.node_id != result.matched_node_id
        ]
        # print(
        #     f"{'PASS' if matched else 'FAIL'} {cve_id}: "
        #     f"query node={node_id}, matched={matched_node_ids}, "
        #     f"matched CVE={matched_node.get('cve_id') if matched_node else None}, "
        #     f"expected node in path={expected_node_in_path}, "
        #     f"path nodes={','.join(sorted(returned_node_ids))}"
        # )
        if matched:
            metrics["correct"] += 1
        else:
            metrics["misses"] += 1
            failures.append(
                {
                    "status": "miss",
                    "cwe_id": cwe_id,
                    "tree_file": str(tree_file),
                    "node_id": node_id,
                    "cve_id": cve_id,
                    "matched_node_ids": matched_node_ids,
                    "returned_node_ids": sorted(returned_node_ids),
                    "error": None,
                }
            )

    return {**metrics, "failures": failures}


def _cwe_id_from_path(tree_file: Path) -> str | None:
    for parent in tree_file.parents:
        match = _CWE_PATTERN.search(parent.name)
        if match:
            return match.group().upper()
    return None


def _cwe_id_from_tree(tree_file: Path, tree: dict) -> str:
    cwe_from_path = _cwe_id_from_path(tree_file)
    if cwe_from_path:
        return cwe_from_path

    candidates = [tree.get("cwe_id")]
    nodes = tree.get("nodes")
    if isinstance(nodes, dict):
        for node in nodes.values():
            if not isinstance(node, dict):
                continue
            candidates.append(node.get("cwe_id"))
            features = node.get("features")
            if isinstance(features, dict):
                raw_patch = features.get("raw_patch")
                if isinstance(raw_patch, dict):
                    candidates.append(raw_patch.get("cwe_id"))
    for candidate in candidates:
        if candidate is not None:
            match = _CWE_PATTERN.search(str(candidate))
            if match:
                return match.group().upper()
    raise ValueError(f"Could not determine CWE ID from {tree_file}")


def _cache_path_for_tree(
    base_path: Path | None,
    tree_file: Path,
    trees_dir: Path,
    cache_dir: Path,
    tree_count: int,
    cwe_id: str | None = None,
    cache_per_cwe: bool = False,
) -> Path:
    if cache_per_cwe:
        if not cwe_id:
            raise ValueError("A CWE ID is required for per-CWE cache paths")
        return cache_dir / f"{safe_model_name(cwe_id)}.csv"

    relative_path = tree_file.relative_to(trees_dir).as_posix()
    cache_key = hashlib.sha256(relative_path.encode("utf-8")).hexdigest()[:16]
    if base_path is not None:
        if tree_count == 1:
            return base_path
        suffix = base_path.suffix or ".csv"
        return base_path.with_name(f"{base_path.stem}_{cache_key}{suffix}")
    return cache_dir / f"{cache_key}.csv"


def _persistent_cache_directory(
    cache_root: Path,
    summary_provider: str,
    summary_model: str,
    tree_provider: str,
    tree_model: str,
    retrieval_provider: str,
    retrieval_model: str,
) -> Path:
    configuration_dir = (
        cache_root
        / summary_provider
        / safe_model_name(summary_model)
        / tree_provider
        / safe_model_name(tree_model)
        / retrieval_provider
        / safe_model_name(retrieval_model)
    )
    configuration_dir.mkdir(parents=True, exist_ok=True)
    timestamped_directories = [
        path
        for path in configuration_dir.iterdir()
        if path.is_dir() and _CACHE_TIMESTAMP_PATTERN.fullmatch(path.name)
    ]
    if timestamped_directories:
        return max(timestamped_directories, key=lambda path: path.name)

    cache_directory = configuration_dir / time.strftime(
        "%Y%m%d_%H%M%S", time.gmtime()
    )
    cache_directory.mkdir(parents=True, exist_ok=True)
    return cache_directory


def _create_client(provider: str):
    if provider == "openai":
        from openai import OpenAI

        return OpenAI()
    from ollama import Client

    return Client()


def _most_recent_tree_files(
    trees_dir: Path,
    time_after: float | None = None,
) -> list[Path]:
    latest_by_cwe: dict[str, tuple[float, Path]] = {}
    for directory in trees_dir.iterdir():
        if not directory.is_dir():
            continue
        match = _TIMESTAMPED_CWE_DIRECTORY_PATTERN.fullmatch(directory.name)
        if not match:
            continue
        cwe_id, timestamp = match.groups()
        cwe_id = cwe_id.upper()
        timestamp_value = (
            float(timestamp)
            if "_" not in timestamp
            else time.mktime(time.strptime(timestamp, "%Y%m%d_%H%M%S"))
        )
        if time_after is not None and timestamp_value < time_after:
            continue
        latest = latest_by_cwe.get(cwe_id)
        if latest is None or timestamp_value > latest[0]:
            latest_by_cwe[cwe_id] = (timestamp_value, directory)
    return [
        latest_by_cwe[cwe_id][1] / "tree.json"
        for cwe_id in sorted(latest_by_cwe)
    ]


def main() -> int:
    args = parse_args()
    cache_enabled = getattr(args, "cache", False)
    if not args.trees_dir.is_dir():
        raise ValueError(f"Tree directory does not exist: {args.trees_dir}")

    persistent_cache_dir = None
    if cache_enabled:
        model_configuration = {
            "summary_provider": getattr(args, "summary_provider", None),
            "summary_model": getattr(args, "summary_model", None),
            "tree_provider": getattr(args, "tree_provider", None),
            "tree_model": getattr(args, "tree_model", None),
        }
        missing = [name for name, value in model_configuration.items() if not value]
        if missing:
            raise ValueError(
                "--cache requires "
                + ", ".join(f"--{name.replace('_', '-')}" for name in missing)
            )
        persistent_cache_dir = _persistent_cache_directory(
            Path(__file__).resolve().parents[1] / "retrieval" / "caches",
            model_configuration["summary_provider"],
            model_configuration["summary_model"],
            model_configuration["tree_provider"],
            model_configuration["tree_model"],
            args.provider,
            args.model,
        )
        print(f"Using persistent per-CWE cache directory: {persistent_cache_dir}")

    trees_dir = args.trees_dir.resolve()
    tree_files = _most_recent_tree_files(
        trees_dir,
        getattr(args, "run_start", None),
    )
    if not tree_files:
        raise ValueError(
            f"No timestamped CWE tree directories found in {trees_dir}"
        )

    retriever = GuidanceRetriever(
        _create_client(args.provider), args.provider, args.model
    )
    metrics_by_cwe: dict[str, dict[str, int]] = {}
    failures = []
    tree_summaries = []

    with TemporaryDirectory(prefix="leaf-retrieval-") as temporary_cache:
        cache_dir = Path(temporary_cache)
        for tree_file in tree_files:
            cwe_id = _cwe_id_from_path(tree_file) or "UNKNOWN"
            tree_counted = False
            try:
                with tree_file.open(encoding="utf-8") as handle:
                    tree = json.load(handle)
                if not isinstance(tree, dict):
                    raise ValueError("Tree JSON must contain an object")
                cwe_id = _cwe_id_from_tree(tree_file, tree)
                tree_metrics = metrics_by_cwe.setdefault(cwe_id, _empty_metrics())
                tree_metrics["trees"] += 1
                tree_counted = True
                nodes = tree.get("nodes")
                if not isinstance(nodes, dict):
                    raise ValueError("Tree must contain a 'nodes' object")

                cve_nodes = []
                malformed_nodes = 0
                for node_id, node in nodes.items():
                    if not isinstance(node, dict):
                        malformed_nodes += 1
                        _record_error(
                            tree_metrics,
                            failures,
                            tree_file,
                            cwe_id,
                            "Node must be a JSON object",
                            node_id=str(node_id),
                        )
                        continue
                    cve_id = node.get("cve_id")
                    vulnerable_code = node.get("vulnerable_code")
                    if not cve_id and not vulnerable_code:
                        continue
                    if not cve_id or not vulnerable_code:
                        malformed_nodes += 1
                        missing = [
                            field
                            for field, value in (
                                ("cve_id", cve_id),
                                ("vulnerable_code", vulnerable_code),
                            )
                            if not value
                        ]
                        _record_error(
                            tree_metrics,
                            failures,
                            tree_file,
                            cwe_id,
                            f"Node is missing required field(s): {', '.join(missing)}",
                            node_id=str(node.get("node_id", node_id)),
                            cve_id=str(cve_id) if cve_id else None,
                        )
                        continue
                    cve_nodes.append(node)

                if not cve_nodes and not malformed_nodes:
                    _record_error(
                        tree_metrics,
                        failures,
                        tree_file,
                        cwe_id,
                        "No nodes with both 'cve_id' and 'vulnerable_code'",
                    )
                elif cve_nodes:
                    cache_dir_for_run = persistent_cache_dir or cache_dir
                    cache_path = _cache_path_for_tree(
                        args.cache_path,
                        tree_file,
                        trees_dir,
                        cache_dir_for_run,
                        len(tree_files),
                        cwe_id=cwe_id,
                        cache_per_cwe=cache_enabled,
                    )
                    cache_path.parent.mkdir(parents=True, exist_ok=True)
                    result = run_retrieval_checks(
                        tree,
                        cve_nodes,
                        retriever,
                        cwe_id,
                        args.description,
                        str(cache_path),
                        tree_file,
                        getattr(args, "top_k", 1),
                    )
                    tree_metrics["correct"] += result["correct"]
                    tree_metrics["misses"] += result["misses"]
                    tree_metrics["errors"] += result["errors"]
                    failures.extend(result["failures"])

                tree_summaries.append(
                    {
                        "cwe_id": cwe_id,
                        "tree_file": str(tree_file),
                        "queries": len(cve_nodes),
                        "max_depth": tree.get("max_depth"),
                    }
                )
            except Exception as error:
                if not tree_counted:
                    tree_metrics = metrics_by_cwe.setdefault(cwe_id, _empty_metrics())
                    tree_metrics["trees"] += 1
                _record_error(
                    tree_metrics,
                    failures,
                    tree_file,
                    cwe_id,
                    error,
                )

    max_depth_by_cwe = {}
    for summary in tree_summaries:
        cwe_id = summary["cwe_id"]
        depth = summary["max_depth"]
        if depth is not None:
            max_depth_by_cwe[cwe_id] = max(
                max_depth_by_cwe.get(cwe_id, depth), depth
            )
    per_cwe = {
        cwe_id: {
            **_metrics_with_accuracy(metrics_by_cwe[cwe_id]),
            "max_depth": max_depth_by_cwe.get(cwe_id),
        }
        for cwe_id in sorted(metrics_by_cwe)
    }
    cumulative = _empty_metrics()
    cumulative_by_cwe = []
    for cwe_id in sorted(metrics_by_cwe):
        for field in ("correct", "misses", "errors", "trees"):
            cumulative[field] += metrics_by_cwe[cwe_id][field]
        cumulative_by_cwe.append(
            {
                "through_cwe": cwe_id,
                **_metrics_with_accuracy(cumulative),
            }
        )

    report = {
        "trees_dir": str(trees_dir),
        "provider": args.provider,
        "model": args.model,
        "retrieval_provider": args.provider,
        "retrieval_model": args.model,
        "summary_provider": getattr(args, "summary_provider", None),
        "summary_model": getattr(args, "summary_model", None),
        "tree_provider": getattr(args, "tree_provider", None),
        "tree_model": getattr(args, "tree_model", None),
        "top_k": getattr(args, "top_k", 1),
        "accuracy_denominator": (
            "all eligible queries plus query/tree errors; misses and errors "
            "both reduce accuracy and are listed separately"
        ),
        "per_cwe": per_cwe,
        "cumulative_by_cwe": cumulative_by_cwe,
        "overall": _metrics_with_accuracy(cumulative),
        "trees": tree_summaries,
        "failures": failures,
    }
    report_path = args.report or trees_dir / f"retrieval_report_{int(time.time())}.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print("\nPer-CWE retrieval accuracy:")
    running = _empty_metrics()
    for cwe_id, metrics in per_cwe.items():
        percent = (
            f"{metrics['accuracy']:.1%}" if metrics["accuracy"] is not None else "n/a"
        )
        print(
            f"{cwe_id}: {metrics['correct']}/{metrics['total']} ({percent}); "
            f"misses={metrics['misses']}, errors={metrics['errors']}"
        )
        for field in ("correct", "misses", "errors", "trees"):
            running[field] += metrics[field]
        cumulative_metrics = _metrics_with_accuracy(running)
        cumulative_percent = (
            f"{cumulative_metrics['accuracy']:.1%}"
            if cumulative_metrics["accuracy"] is not None
            else "n/a"
        )
        print(
            f"  Cumulative: {cumulative_metrics['correct']}/"
            f"{cumulative_metrics['total']} ({cumulative_percent}); "
            f"misses={cumulative_metrics['misses']}, "
            f"errors={cumulative_metrics['errors']}"
        )

    print(f"\nReport saved to {report_path}")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
