#!/usr/bin/env python3
"""Generate API summaries and per-CWE guidance trees, or build from saved summaries."""

import argparse
import json
import re
from pathlib import Path
from time import time
from typing import Any

import pandas as pd
from tqdm import tqdm

from vulnrepair.guidance import TreeConfig
from vulnrepair.naming import safe_model_name
from vulnrepair.summary import SummaryGenerationRequest, SummaryGenerator


DEFAULT_INPUT = (
    Path(__file__).resolve().parents[1]
    / "data"
    / "extracted"
    / "primevul_train_cleaned_final.csv"
)
_CWE_PATTERN = re.compile(r"CWE-\d+", re.IGNORECASE)


def parse_cwe_ids(value: Any) -> list[str]:
    """Extract canonical CWE IDs from PrimeVul's stringified CWE lists."""
    if value is None or pd.isna(value):
        return []
    return list(dict.fromkeys(match.upper() for match in _CWE_PATTERN.findall(str(value))))


def _json_value(value: Any) -> Any:
    if pd.isna(value):
        return None
    if hasattr(value, "item"):
        return value.item()
    return value


def _write_tree(
    patches: pd.DataFrame,
    cwe_id: str,
    tree_output_dir: Path,
    config: TreeConfig,
) -> None:
    from mining.trees.utils import build_tree as tree_builder

    root, nodes, depth = tree_builder.build_tree(patches, config)
    package = tree_builder.create_experiment_package(
        cwe_id, root, nodes, len(patches), depth
    )
    tree_dir = tree_output_dir / f"{cwe_id}_{int(time())}"
    tree_dir.mkdir(parents=True, exist_ok=True)

    tree_data = {
        "root": root.node_id,
        "max_depth": depth,
        "total_nodes": len(nodes),
        "nodes": {
            node_id: tree_builder.node_to_dict(node)
            for node_id, node in nodes.items()
        },
    }
    (tree_dir / "tree.json").write_text(
        json.dumps(tree_data, indent=2, default=str) + "\n", encoding="utf-8"
    )
    (tree_dir / "experiment_package.json").write_text(
        json.dumps(tree_builder.package_to_dict(package), indent=2, default=str)
        + "\n",
        encoding="utf-8",
    )
    for layer, guidance in package.layer_guidances.items():
        (tree_dir / f"guidance_layer_{layer}.md").write_text(
            guidance.formatted_prompt, encoding="utf-8"
        )
    combined = ["# Combined Guidance (All Layers)\n"]
    for layer in sorted(package.layer_guidances):
        combined.extend(["\n---\n", package.layer_guidances[layer].formatted_prompt])
    (tree_dir / "guidance_combined.md").write_text(
        "\n".join(combined), encoding="utf-8"
    )
    print(f"Saved {cwe_id} tree to {tree_dir}")


def build_trees_from_summaries(
    summaries_path: Path,
    tree_output_dir: Path,
    tree_config: TreeConfig,
    cwe_filter: set[str] | None = None,
) -> None:
    """Build trees from a saved summary JSONL file without regenerating summaries."""
    summaries_by_cwe: dict[str, list[dict[str, Any]]] = {}
    with summaries_path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid summary JSON at {summaries_path}:{line_number}"
                ) from exc
            if not isinstance(record, dict):
                raise ValueError(
                    f"Summary record at {summaries_path}:{line_number} "
                    "must be a JSON object"
                )
            cwe_id = record.get("cwe_id")
            if not isinstance(cwe_id, str) or not cwe_id.strip():
                raise ValueError(
                    f"Summary record at {summaries_path}:{line_number} "
                    "is missing a usable cwe_id"
                )
            cwe_id = cwe_id.upper()
            if cwe_filter and cwe_id not in cwe_filter:
                continue
            summaries_by_cwe.setdefault(cwe_id, []).append(record)

    if not summaries_by_cwe:
        raise ValueError(
            f"No summary records found in {summaries_path}"
            + (" for the requested CWEs" if cwe_filter else "")
        )

    from mining.trees.utils import build_tree as tree_builder

    for cwe_id, summary_records in tqdm(
        sorted(summaries_by_cwe.items()),
        desc="Building guidance trees",
        unit="tree",
    ):
        patches = tree_builder.prepare_patches_from_summary_files(
            pd.DataFrame(summary_records)
        )
        _write_tree(patches, cwe_id, tree_output_dir, tree_config)


def run_pipeline(
    input_path: Path,
    output_dir: Path,
    summary_generator: SummaryGenerator,
    prompt_mode: str,
    tree_config: TreeConfig,
    tree_output_dir: Path,
    num_variants: int = 1,
    chunk_size: int = 1000,
    max_examples: int | None = None,
    cwe_filter: set[str] | None = None,
    build_trees: bool = True,
) -> None:
    if num_variants < 1:
        raise ValueError("--num-variants must be at least 1")
    if chunk_size < 1:
        raise ValueError("--chunk-size must be at least 1")
    if max_examples is not None and max_examples < 1:
        raise ValueError("--max-examples must be at least 1")

    output_dir.mkdir(parents=True, exist_ok=True)
    summary_path = output_dir / f"nl_summaries_{int(time())}.jsonl"
    if summary_path.exists():
        raise FileExistsError(
            f"Summary output file already exists: {summary_path}. "
            "Choose a fresh --output-dir to avoid mixing runs."
        )
    summaries_by_cwe: dict[str, list[dict[str, Any]]] = {}
    processed = 0
    if max_examples is not None:
        summary_total = max_examples
    else:
        summary_total = sum(
            len(chunk)
            for chunk in pd.read_csv(input_path, chunksize=chunk_size)
        )

    with tqdm(
        total=summary_total,
        desc="Generating summaries",
        unit="row",
    ) as summary_progress:
        for chunk in pd.read_csv(input_path, chunksize=chunk_size):
            required = {"patch", "cwe", "cve", "message", "vul_func"}
            missing = required - set(chunk.columns)
            if missing:
                raise ValueError(
                    f"Input CSV is missing required columns: {', '.join(sorted(missing))}"
                )

            for row_index, row in chunk.iterrows():
                if max_examples is not None and processed >= max_examples:
                    break
                cwe_ids = parse_cwe_ids(row["cwe"])
                if cwe_filter:
                    cwe_ids = [cwe for cwe in cwe_ids if cwe in cwe_filter]
                patch = row["patch"]
                if not cwe_ids or not isinstance(patch, str) or not patch.strip():
                    summary_progress.update(1)
                    continue

                source_row = processed
                request = SummaryGenerationRequest(
                    patch=patch,
                    cwe_id=", ".join(cwe_ids),
                    commit_message="" if pd.isna(row["message"]) else str(row["message"]),
                    num_variants=num_variants,
                    prompt_mode=prompt_mode,
                )
                summaries = summary_generator.generate(request)
                for result in summaries:
                    for cwe_id in cwe_ids:
                        record = {
                            "patch_id": str(source_row),
                            "original_index": str(source_row),
                            "source_row": source_row,
                            "cve_id": _json_value(row["cve"]),
                            "cwe_id": cwe_id,
                            "summary": result.summary,
                            "input_prompt": result.input_prompt,
                            "input_tokens": result.input_tokens,
                            "output_tokens": result.output_tokens,
                            "patch": patch,
                            "vulnerable_code": _json_value(row["vul_func"]),
                        }
                        with summary_path.open("a", encoding="utf-8") as handle:
                            handle.write(json.dumps(record, default=str) + "\n")
                        summaries_by_cwe.setdefault(cwe_id, []).append(record)
                processed += 1
                summary_progress.update(1)
            if max_examples is not None and processed >= max_examples:
                break

    if processed == 0:
        raise ValueError("No rows with a patch and a usable CWE ID were found")

    if build_trees:
        from mining.trees.utils import build_tree as tree_builder

        for cwe_id, summary_records in tqdm(
            sorted(summaries_by_cwe.items()),
            desc="Building guidance trees",
            unit="tree",
        ):
            records = pd.DataFrame(summary_records)
            patches = tree_builder.prepare_patches_from_summary_files(records)
            _write_tree(patches, cwe_id, tree_output_dir, tree_config)

    print(f"Completed summaries for {processed} input rows in {summary_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate LLM summaries and CWE guidance trees from PrimeVul."
    )
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument(
        "--summaries-file",
        type=Path,
        help="Build trees from this saved summary JSONL instead of generating summaries.",
    )
    parser.add_argument(
        "--summaries-only",
        action="store_true",
        help="Generate summaries without building trees.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Output directory; defaults to mining/summaries/{dataset}/{provider}/{model}.",
    )
    parser.add_argument("--provider", choices=("openai", "ollama"), default="openai")
    parser.add_argument("--model", default=None, help="Summary model; provider default if omitted")
    parser.add_argument("--prompt-mode", choices=("orig", "hybrid", "semantic"), default="orig")
    parser.add_argument(
        "--num-variants",
        type=int,
        default=1,
        help="Number of summaries to generate per input patch.",
    )
    parser.add_argument("--tree-provider", choices=("openai", "ollama"), default="openai")
    parser.add_argument("--tree-model", default="gpt-4o")
    parser.add_argument(
        "--tree-type",
        choices=("vulnerability", "repair", "combined"),
        default="combined",
    )
    parser.add_argument("--tree-max-tokens", type=int, default=1000000)
    parser.add_argument(
        "--tree-output-dir",
        type=Path,
        help="Tree output directory override.",
    )
    parser.add_argument("--chunk-size", type=int, default=1000)
    parser.add_argument("--max-examples", type=int, default=None)
    parser.add_argument(
        "--cwe",
        action="append",
        help="Limit to this CWE (repeatable); default processes all CWE IDs.",
    )
    args = parser.parse_args()

    if args.summaries_file and args.summaries_only:
        parser.error("--summaries-file and --summaries-only cannot be combined")
    if args.summaries_file and not args.summaries_file.is_file():
        parser.error(f"Summary JSONL does not exist: {args.summaries_file}")
    if not args.summaries_file and not args.input.is_file():
        parser.error(f"Input CSV does not exist: {args.input}")

    dataset_name = (
        "primevul_train"
        if args.input.resolve() == DEFAULT_INPUT.resolve()
        else args.input.stem
    )
    tree_config = TreeConfig(
        provider=args.tree_provider,
        model=args.tree_model,
        tree_type=args.tree_type,
        max_tokens=args.tree_max_tokens,
    )
    tree_output_dir = args.tree_output_dir or (
        Path(__file__).resolve().parents[1]
        / "mining"
        / "trees"
        / dataset_name
        / tree_config.provider
        / safe_model_name(tree_config.model)
    )
    if args.summaries_file:
        build_trees_from_summaries(
            summaries_path=args.summaries_file,
            tree_output_dir=tree_output_dir,
            tree_config=tree_config,
            cwe_filter={cwe.upper() for cwe in args.cwe} if args.cwe else None,
        )
        return

    summary_generator = SummaryGenerator(provider=args.provider, model=args.model)
    safe_model = safe_model_name(summary_generator.model)
    output_dir = args.output_dir or (
        Path(__file__).resolve().parents[1]
        / "mining"
        / "summaries"
        / dataset_name
        / summary_generator.provider
        / safe_model
    )
    run_pipeline(
        input_path=args.input,
        output_dir=output_dir,
        summary_generator=summary_generator,
        prompt_mode=args.prompt_mode,
        tree_config=tree_config,
        chunk_size=args.chunk_size,
        max_examples=args.max_examples,
        cwe_filter={cwe.upper() for cwe in args.cwe} if args.cwe else None,
        tree_output_dir=tree_output_dir,
        num_variants=args.num_variants,
        build_trees=not args.summaries_only,
    )


if __name__ == "__main__":
    main()
