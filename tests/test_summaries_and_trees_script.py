import json
import sys

import pandas as pd

import scripts.generate_summaries_and_trees as generation_script
from scripts.generate_summaries_and_trees import (
    build_trees_from_summaries,
    parse_cwe_ids,
    run_pipeline,
)
from vulnrepair.guidance import TreeConfig
from vulnrepair.naming import safe_model_name
from vulnrepair.summary import SummaryGenerationResult


def test_parse_cwe_ids_from_primevul_values():
    assert parse_cwe_ids("['CWE-79', 'CWE-125', 'CWE-79']") == [
        "CWE-79",
        "CWE-125",
    ]
    assert parse_cwe_ids(None) == []


def test_main_places_trees_under_tree_provider_and_model(monkeypatch, tmp_path):
    input_path = tmp_path / "custom_dataset.csv"
    input_path.write_text("patch,cwe,cve,message,vul_func\n", encoding="utf-8")
    captured = {}

    class FakeSummaryGenerator:
        def __init__(self, provider, model):
            self.provider = provider
            self.model = model

    monkeypatch.setattr(generation_script, "SummaryGenerator", FakeSummaryGenerator)
    monkeypatch.setattr(
        generation_script,
        "__file__",
        str(tmp_path / "scripts" / "generate_summaries_and_trees.py"),
    )
    monkeypatch.setattr(
        generation_script,
        "run_pipeline",
        lambda **kwargs: captured.update(kwargs),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "generate_summaries_and_trees.py",
            "--input",
            str(input_path),
            "--provider",
            "ollama",
            "--model",
            "summary-model",
            "--tree-provider",
            "openai",
            "--tree-model",
            "tree-model",
            "--max-examples",
            "4",
        ],
    )

    generation_script.main()

    assert captured["tree_config"].provider == "openai"
    assert captured["tree_config"].model == "tree-model"
    assert captured["tree_output_dir"] == (
        tmp_path
        / "mining"
        / "trees"
        / "custom_dataset"
        / "openai"
        / safe_model_name("tree-model")
    )
    assert captured["max_examples"] == 4


def test_build_trees_from_saved_summaries_without_regenerating(tmp_path, monkeypatch):
    summaries_path = tmp_path / "saved-summaries.jsonl"
    records = [
        {
            "cwe_id": "CWE-79",
            "patch_id": "0",
            "summary": (
                "VUL_SUMMARY: Untrusted input reaches a parser.\n"
                "STRATEGY_SUMMARY: Validate input before parsing."
            ),
            "input_prompt": "Patch:\n--- old\n+++ new",
            "cve_id": "CVE-2024-1234",
            "vulnerable_code": "unsafe(input)",
        },
        {
            "cwe_id": "CWE-79",
            "patch_id": "1",
            "summary": "VUL_SUMMARY: Another input weakness.",
            "input_prompt": "Patch:\n--- old\n+++ fixed",
            "cve_id": "CVE-2024-5678",
            "vulnerable_code": "unsafe(other)",
        },
    ]
    summaries_path.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )
    written = []
    monkeypatch.setattr(
        generation_script,
        "_write_tree",
        lambda patches, cwe_id, output_dir, config: written.append(
            (patches, cwe_id, output_dir, config)
        ),
    )
    output_dir = tmp_path / "trees"
    config = TreeConfig(provider="openai", model="tree-model")

    build_trees_from_summaries(summaries_path, output_dir, config)

    assert len(written) == 1
    patches, cwe_id, received_output_dir, received_config = written[0]
    assert cwe_id == "CWE-79"
    assert received_output_dir == output_dir
    assert received_config is config
    assert len(patches) == 2
    assert patches.iloc[0]["strategy_summary"] == "Validate input before parsing."


def test_pipeline_can_generate_summaries_without_building_trees(monkeypatch, tmp_path):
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
            return [
                SummaryGenerationResult(
                    variant_id=0,
                    summary="VUL_SUMMARY: Untrusted input is used without validation.",
                    input_prompt=f"Patch:\n{request.patch}",
                )
            ]

    def fail_if_tree_is_built(*args, **kwargs):
        raise AssertionError("Summary-only mode must not build trees")

    monkeypatch.setattr(generation_script, "_write_tree", fail_if_tree_is_built)
    run_pipeline(
        input_path=input_path,
        output_dir=tmp_path / "summaries",
        summary_generator=FakeSummaryGenerator(),
        prompt_mode="orig",
        tree_config=TreeConfig(provider="openai", model="unused"),
        tree_output_dir=tmp_path / "trees",
        max_examples=1,
        build_trees=False,
    )

    assert len(list((tmp_path / "summaries").glob("nl_summaries_*.jsonl"))) == 1
    assert not (tmp_path / "trees").exists()


def test_pipeline_writes_summary_and_single_leaf_tree(monkeypatch, tmp_path):
    from mining.trees.utils import build_tree as tree_builder

    monkeypatch.setattr(tree_builder, "get_llm", lambda config: object())
    monkeypatch.setattr(
        tree_builder,
        "generate_response",
        lambda config, prompt: json.dumps(
            {
                "label": "Validate input",
                "summary": "Untrusted input is used without validation.",
                "guidance": "Validate input before use.",
            }
        ),
    )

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

    tree_path = next(tree_output_dir.glob("CWE-79_*/tree.json"))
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
    schemas = []

    def fake_generate_response(config, prompt, output_schema=None):
        schemas.append(output_schema)
        return json.dumps(
            {
                "reasoning": "There is one shared strategy.",
                "groups": [{"members": [0, 1, 2], "strategy": "example"}],
            }
        )

    monkeypatch.setattr(tree_builder, "generate_response", fake_generate_response)

    groups = tree_builder.group_nodes_by_llm(nodes, 1, TreeConfig())
    output = capsys.readouterr().out

    assert schemas[0]["required"] == ["reasoning", "groups"]
    assert schemas[0]["properties"]["groups"]["items"]["required"] == [
        "start",
        "end",
        "strategy",
    ]
    assert len(groups) == 3
    assert "[Grouping] Error at depth 1:" in output
    assert "Group 0 is missing required field(s) ['end', 'start']" in output
    assert "received keys: ['members', 'strategy']" in output


def test_grouping_accepts_schema_constrained_ranges(monkeypatch):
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
    responses = []

    def fake_generate_response(config, prompt, output_schema=None):
        responses.append(output_schema)
        return json.dumps(
            {
                "reasoning": "Two distinct strategies are represented.",
                "groups": [
                    {"start": 0, "end": 1, "strategy": "strategy A"},
                    {"start": 2, "end": 2, "strategy": "strategy B"},
                ],
            }
        )

    monkeypatch.setattr(tree_builder, "generate_response", fake_generate_response)

    groups = tree_builder.group_nodes_by_llm(nodes, 1, TreeConfig())

    assert responses[0] == tree_builder._grouping_output_schema()
    assert [[node.patches[0] for node in group] for group in groups] == [
        ["0", "1"],
        ["2"],
    ]
