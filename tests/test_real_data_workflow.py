"""Bounded integration test for the public API against available local real data."""

import json
from dataclasses import asdict
import importlib
from pathlib import Path

import pandas as pd
import pytest

from vulnrepair.data import PrimeVulLoader
from vulnrepair.evaluation import Evaluator
from vulnrepair.guidance import (
    GuidanceGenerationRequest,
    GuidanceGenerator,
    TreeConfig,
)
from vulnrepair.repair import LLMClient, RepairRequest, Repairer
from vulnrepair.retrieval import GuidanceRetriever, RetrievalQuery


ROOT = Path(__file__).resolve().parents[1]
RAW_DATA = ROOT / "data" / "raw" / "primevul_train.jsonl"
SUMMARIES = ROOT / "mining" / "summaries"
CACHES = ROOT / "retrieval" / "caches"
ARTIFACTS = ROOT / "tests" / "artifacts" / "real_data_workflow"
TARGET_CWE = "CWE-310"
MAX_RAW_RECORDS_TO_SCAN = 1_000
SUMMARY_RECORD_LIMIT = 2


def _read_real_primevul_record():
    with RAW_DATA.open(encoding="utf-8") as handle:
        for index, line in enumerate(handle):
            if index >= MAX_RAW_RECORDS_TO_SCAN:
                break
            record = json.loads(line)
            if (
                str(record.get("target")) == "1"
                and TARGET_CWE in str(record.get("cwe", ""))
                and str(record.get("func", "")).strip()
            ):
                return record
    pytest.skip(f"No positive {TARGET_CWE} sample found in the scanned PrimeVul records")


def _read_real_summaries(vulnerable_code):
    code_anchors = [
        line.strip()
        for line in vulnerable_code.splitlines()
        if len(line.strip()) >= 24
    ]
    selected = []
    for path in sorted(SUMMARIES.rglob("*.jsonl")):
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                record = json.loads(line)
                if (
                    TARGET_CWE in str(record.get("cwe_id", ""))
                    and record.get("summary")
                    and record.get("input_prompt")
                    and any(
                        anchor in record["input_prompt"] for anchor in code_anchors
                    )
                ):
                    record["source_file"] = str(path.relative_to(ROOT))
                    selected.append(record)
                    if len(selected) == SUMMARY_RECORD_LIMIT:
                        return selected
    pytest.skip(f"Fewer than {SUMMARY_RECORD_LIMIT} usable {TARGET_CWE} summaries found")


def _write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, default=str) + "\n", encoding="utf-8")


def _retrieval_tree(node_id):
    return {
        "nodes": {
            "leaf": {
                "node_id": node_id,
                "depth": 0,
                "guidance": "Check the vulnerable operation's preconditions.",
                "children": [],
            },
            "root": {
                "node_id": "root",
                "depth": 1,
                "guidance": "Validate inputs before using them.",
                "children": [node_id],
            },
        }
    }


def test_guidance_retrieval_uses_existing_real_cache_without_llm_call():
    cache_path = CACHES / "retrieval_cache_CWE-416"
    if not cache_path.is_file():
        pytest.skip("The local CWE-416 retrieval cache is not available")

    cache = pd.read_csv(cache_path)
    cached_record = cache.iloc[0]
    query = RetrievalQuery(
        vulnerable_code=cached_record["vuln_code"],
        cwe_id="CWE-416",
        description="Use after free",
        tree=_retrieval_tree(cached_record["most_similar_summary_id"]),
        cache_path=str(cache_path),
    )

    class UnexpectedResponses:
        def create(self, **kwargs):
            raise AssertionError("A cache hit must not invoke the LLM")

    class UnexpectedClient:
        responses = UnexpectedResponses()

    result = GuidanceRetriever(
        UnexpectedClient(), "openai", "test-placeholder"
    ).retrieve(query)

    assert result.vulnerability_summary == cached_record["vuln_code_summary"]
    assert result.matched_node_id == str(cached_record["most_similar_summary_id"])
    assert result.explanation == cached_record["explanation"]
    assert result.guidance == (
        "[root] Validate inputs before using them.\n"
        f"    -> [{result.matched_node_id}] "
        "Check the vulnerable operation's preconditions.\n"
    )


def test_guidance_retrieval_generates_and_caches_on_miss(tmp_path):
    source_cache = CACHES / "retrieval_cache_CWE-416"
    if not source_cache.is_file():
        pytest.skip("The local CWE-416 retrieval cache is not available")

    cached_record = pd.read_csv(source_cache).iloc[0]
    code = cached_record["vuln_code"]
    cache_path = tmp_path / "retrieval-cache.csv"
    tree = _retrieval_tree("leaf-generated")

    class FakeResponse:
        def __init__(self, output_text):
            self.output_text = output_text

    class FakeResponses:
        def __init__(self):
            self.calls = []
            self.outputs = [
                "A use-after-free can occur while processing the object.",
                json.dumps({
                    "matches": [{
                        "node_id": "leaf-generated",
                        "explanation": (
                            "The failure involves using an object after release."
                        ),
                    }]
                }),
            ]

        def create(self, **kwargs):
            self.calls.append(kwargs)
            return FakeResponse(self.outputs.pop(0))

    class FakeClient:
        def __init__(self):
            self.responses = FakeResponses()

    client = FakeClient()
    retriever = GuidanceRetriever(client, "openai", "test-placeholder")
    query = RetrievalQuery(
        vulnerable_code=code,
        cwe_id="CWE-416",
        description="Use after free",
        tree=tree,
        cache_path=str(cache_path),
    )

    result = retriever.retrieve(query)

    assert len(client.responses.calls) == 2
    assert result.vulnerability_summary.startswith("A use-after-free")
    assert result.matched_node_id == "leaf-generated"
    assert result.explanation == "The failure involves using an object after release."
    assert result.guidance == (
        "[root] Validate inputs before using them.\n"
        "    -> [leaf-generated] "
        "Check the vulnerable operation's preconditions.\n"
    )
    saved_cache = pd.read_csv(cache_path)
    assert len(saved_cache) == 1
    assert saved_cache.iloc[0]["vuln_code"] == code
    assert saved_cache.iloc[0]["most_similar_summary_id"] == "leaf-generated"
    assert "most_similar_summary" not in saved_cache.columns
    assert json.loads(saved_cache.iloc[0]["top_k_matches"]) == [
        {
            "node_id": "leaf-generated",
            "explanation": "The failure involves using an object after release.",
        }
    ]

    class UnexpectedResponses:
        def create(self, **kwargs):
            raise AssertionError("The newly written cache entry should be reused")

    class UnexpectedClient:
        responses = UnexpectedResponses()

    cached_result = GuidanceRetriever(
        UnexpectedClient(), "openai", "test-placeholder"
    ).retrieve(query)
    assert cached_result == result


def test_guidance_cache_keeps_results_separate_by_top_k(tmp_path, monkeypatch):
    retrieval_module = importlib.import_module("retrieval.retrieve_guidance")
    cache_path = tmp_path / "cwe-cache.csv"
    selection_calls = []
    monkeypatch.setattr(
        retrieval_module,
        "process_vulnerable_code",
        lambda **kwargs: "vulnerability summary",
    )

    def select_matches(*args, top_k):
        selection_calls.append(top_k)
        matches = [
            {"node_id": f"node-{index}", "explanation": f"match {index}"}
            for index in range(1, top_k + 1)
        ]
        if top_k == 1:
            return matches[0]["node_id"], matches[0]["explanation"]
        return matches[0]["node_id"], matches[0]["explanation"], matches

    monkeypatch.setattr(
        retrieval_module, "retrieve_most_similar_summary", select_matches
    )
    monkeypatch.setattr(retrieval_module, "retrieve_subtree", lambda *args: [])
    monkeypatch.setattr(retrieval_module, "extract_guidance", lambda nodes: "")
    monkeypatch.setattr(retrieval_module, "log_retrieval_call", lambda **kwargs: None)
    arguments = {
        "client": object(),
        "provider": "openai",
        "model": "test-model",
        "vul_code": "unsafe()",
        "cwe_id": "CWE-79",
        "description": None,
        "tree_json": {"nodes": {}},
        "cache_path": str(cache_path),
    }

    first_top_one = retrieval_module.retrieve_guidance(**arguments, top_k=1)
    top_three = retrieval_module.retrieve_guidance(**arguments, top_k=3)
    cached_top_one = retrieval_module.retrieve_guidance(**arguments, top_k=1)

    assert selection_calls == [1, 3]
    assert first_top_one == cached_top_one
    assert len(top_three[4]) == 3
    saved_cache = pd.read_csv(cache_path)
    assert saved_cache["top_k"].tolist() == [1, 3]


def test_real_data_public_api_workflow(monkeypatch):
    if not RAW_DATA.is_file() or not SUMMARIES.is_dir():
        pytest.skip("The ignored raw dataset and mined summaries are not available")

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    primevul_record = _read_real_primevul_record()
    summary_records = _read_real_summaries(primevul_record["func"])

    primevul_sample_path = ARTIFACTS / "primevul_sample.jsonl"
    primevul_sample_path.write_text(
        json.dumps(primevul_record) + "\n", encoding="utf-8"
    )
    (ARTIFACTS / "summary_samples.jsonl").write_text(
        "".join(json.dumps(record) + "\n" for record in summary_records),
        encoding="utf-8",
    )

    dataset = PrimeVulLoader().load(
        primevul_sample_path,
        patch_column="func",
        vul_func_column="func",
    )
    assert len(dataset.examples) == 1
    example = dataset.examples[0]
    assert example.cve_id == primevul_record.get("cve")
    assert example.vulnerable_code
    assert TARGET_CWE in str(example.cwe_id)

    from mining.trees.utils import build_tree as tree_builder

    summary_patches = tree_builder.prepare_patches_from_summary_files(
        pd.DataFrame.from_records(summary_records)
    )
    assert len(summary_patches) == SUMMARY_RECORD_LIMIT
    reference_patch = str(summary_patches.iloc[0]["patch"]).strip()
    assert reference_patch

    guidance_calls = []

    def fake_get_llm(config):
        return object()

    def fake_generate_response(config, prompt):
        guidance_calls.append(prompt)
        return json.dumps(
            {
                "label": "Validate protocol boundaries",
                "summary": "A broad version check applies protocol behavior incorrectly.",
                "guidance": "Match behavior to the exact protocol version before selecting algorithms.",
            }
        )

    monkeypatch.setattr(tree_builder, "get_llm", fake_get_llm)
    monkeypatch.setattr(tree_builder, "generate_response", fake_generate_response)
    generated = GuidanceGenerator().generate(
        GuidanceGenerationRequest(
            patches=summary_patches,
            config=TreeConfig(
                min_group_size=2,
                max_group_size=2,
                force_merge_threshold=2,
                provider="openai",
                model="test-placeholder",
                tree_type="repair",
            ),
            cwe_id=TARGET_CWE,
        )
    )
    root, nodes, depth = generated
    assert guidance_calls
    assert root.guidance

    class FakeResponse:
        output_text = f"<repaired_code>{reference_patch}</repaired_code>"

    class FakeResponses:
        def __init__(self):
            self.calls = []

        def create(self, **kwargs):
            self.calls.append(kwargs)
            return FakeResponse()

    class FakeClient:
        def __init__(self):
            self.responses = FakeResponses()

    fake_client = FakeClient()
    repair_result = Repairer(
        LLMClient("openai", "test-placeholder", client=fake_client)
    ).repair(
        RepairRequest(
            vulnerable_code=example.vulnerable_code,
            guidance=root.guidance,
        )
    )
    assert fake_client.responses.calls
    assert repair_result.repaired_code == reference_patch

    evaluation_input = pd.DataFrame(
        [
            {
                "prompt_template": "zero_shot",
                "guidance_used": True,
                "ground_truth_patch": reference_patch,
                "extracted_patch": repair_result.repaired_code,
            }
        ]
    )
    evaluation = Evaluator().evaluate(evaluation_input)
    assert evaluation.overall["num_samples"] == 1
    assert evaluation.overall["patch_match_rate"] == 1.0

    _write_json(
        ARTIFACTS / "loaded_dataset_sample.json",
        {
            "name": dataset.name,
            "cve_id": example.cve_id,
            "cwe_id": example.cwe_id,
            "vulnerable_code": example.vulnerable_code,
        },
    )
    _write_json(
        ARTIFACTS / "guidance_tree.json",
        {
            "root_id": root.node_id,
            "depth": depth,
            "nodes": {
                node_id: tree_builder.node_to_dict(node)
                for node_id, node in nodes.items()
            },
        },
    )
    _write_json(ARTIFACTS / "repair_result.json", asdict(repair_result))
    evaluation_input.to_csv(ARTIFACTS / "evaluation_input.csv", index=False)
    _write_json(ARTIFACTS / "evaluation_result.json", evaluation.overall)
