import json

import pandas as pd

from scripts.generate_summaries_and_trees import parse_cwe_ids, run_pipeline
from vulnrepair.guidance import TreeConfig
from vulnrepair.summary import SummaryGenerationResult


def test_parse_cwe_ids_from_primevul_values():
    assert parse_cwe_ids("['CWE-79', 'CWE-125', 'CWE-79']") == [
        "CWE-79",
        "CWE-125",
    ]
    assert parse_cwe_ids(None) == []


def test_pipeline_writes_summary_and_single_leaf_tree(tmp_path):
    input_path = tmp_path / "primevul.csv"
    pd.DataFrame(
        [
            {
                "patch": "diff --git a/file b/file",
                "cwe": "['CWE-79']",
                "cve": "CVE-2024-1234",
                "message": "Validate input",
                "vul_func": "unsafe(input)",
            }
        ]
    ).to_csv(input_path, index=False)

    class FakeSummaryGenerator:
        def generate(self, request):
            assert request.num_variants == 1
            return [
                SummaryGenerationResult(
                    variant_id=0,
                    summary=(
                        "VUL_SUMMARY: Untrusted input is used without validation.\n"
                        "STRATEGY_SUMMARY: Validate input before use."
                    ),
                    input_prompt=f"Patch:\n{request.patch}",
                )
            ]

    output_dir = tmp_path / "output"
    tree_output_dir = (
        tmp_path / "mining" / "trees" / "primevul" / "openai" / "test-model"
    )
    run_pipeline(
        input_path=input_path,
        output_dir=output_dir,
        summary_generator=FakeSummaryGenerator(),
        prompt_mode="orig",
        tree_config=TreeConfig(provider="openai", model="test-model"),
        chunk_size=1,
        tree_output_dir=tree_output_dir,
        num_variants=1,
    )

    summary_path = next(output_dir.glob("nl_summaries_*.jsonl"))
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["cve_id"] == "CVE-2024-1234"
    assert summary["patch"] == "diff --git a/file b/file"
    assert "variant_id" not in summary
    assert summary["patch_id"] == "0"

    tree_path = tree_output_dir / "CWE-79" / "tree.json"
    tree = json.loads(tree_path.read_text(encoding="utf-8"))
    leaf = tree["nodes"][tree["root"]]
    assert leaf["cve_id"] == "CVE-2024-1234"
    assert leaf["summary"] == "Untrusted input is used without validation."


def test_grouping_reports_missing_response_fields(monkeypatch, capsys):
    from mining.trees.utils import build_tree as tree_builder

    nodes = tree_builder.build_leaf_nodes(
        pd.DataFrame(
            [
                {"patch_id": str(index), "summary": f"summary {index}", "patch": ""}
                for index in range(3)
            ]
        )
    )
    monkeypatch.setattr(tree_builder, "get_llm", lambda config: object())
    monkeypatch.setattr(
        tree_builder,
        "generate_response",
        lambda config, prompt: json.dumps(
            {"groups": [{"members": [0, 1, 2], "strategy": "example"}]}
        ),
    )

    groups = tree_builder.group_nodes_by_llm(nodes, 1, TreeConfig())
    output = capsys.readouterr().out

    assert len(groups) == 3
    assert "[Grouping] Error at depth 1:" in output
    assert "Group 0 is missing required field(s) ['end', 'start']" in output
    assert "received keys: ['members', 'strategy']" in output
