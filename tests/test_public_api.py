import json

import pandas as pd
import pytest

from vulnrepair.data import CVEFixesLoader, VulnerabilityExample
from vulnrepair.data.filtering import filter_by_cwe
from vulnrepair.data.models import VulnerabilityDataset
from vulnrepair.data.split import split_dataset
from vulnrepair.evaluation import Evaluator, PatchComparator, RepairEvaluation
from vulnrepair.guidance import (
    GuidanceGenerationRequest,
    GuidanceGenerator,
    TreeConfig,
)
from vulnrepair.repair import LLMClient, RepairRequest, Repairer
from vulnrepair.retrieval import (
    GuidanceRetriever,
    RetrievalMatch,
    RetrievalQuery,
    RetrievalResult,
)
from vulnrepair.summary import SummaryGenerationRequest, SummaryGenerator
from vulnrepair.naming import safe_model_name


def test_safe_model_name_is_stable_for_directory_creation():
    assert safe_model_name("gpt-oss:120b-cloud") == "gpt-oss_120b-cloud"
    assert safe_model_name(" provider/model name ") == "provider_model_name"


def test_dataset_loader_normalizes_and_preserves_metadata(tmp_path):
    source = tmp_path / "cvefixes.csv"
    pd.DataFrame(
        {
            "cve_id": ["CVE-2024-1234"],
            "cwe_id": ["CWE-79"],
            "vul_func": ["return input;"],
            "fixed_func": ["return escape(input);"],
            "project": ["example"],
        }
    ).to_csv(source, index=False)

    dataset = CVEFixesLoader().load(source)

    assert dataset.name == "cvefixes"
    assert dataset.examples[0].cve_id == "CVE-2024-1234"
    assert dataset.examples[0].cwe_id == "CWE-79"
    assert dataset.to_frame().loc[0, "project"] == "example"


def test_cwe_filter_and_split_keep_rows():
    dataset = VulnerabilityDataset(
        name="sample",
        examples=[
            VulnerabilityExample(cwe_id="CWE-79", patch="a"),
            VulnerabilityExample(cwe_id="CWE-79", patch="b"),
            VulnerabilityExample(cwe_id="CWE-125", patch="c"),
        ],
    )
    frame = dataset.to_frame()

    filtered = filter_by_cwe(frame, ["cwe-79"])
    split = split_dataset(filtered, cwe_column="cwe", random_state=7)

    assert len(split.train) + len(split.test) == 2
    assert set(split.train["patch"]) | set(split.test["patch"]) == {"a", "b"}


def test_repairer_uses_existing_prompt_and_response_helpers():
    class DummyResponse:
        output_text = "<repaired_code>safe()</repaired_code>"

    class DummyClient:
        responses = None

        def __init__(self):
            self.responses = self

        def create(self, **kwargs):
            return DummyResponse()

    repairer = Repairer(LLMClient("openai", "test-model", client=DummyClient()))

    result = repairer.repair(RepairRequest("unsafe()", prompt_template="zero_shot"))

    assert result.repaired_code == "safe()"
    assert "unsafe()" in result.prompt


def test_guidance_generator_forwards_request_to_tree_builder(monkeypatch):
    from mining.trees.utils import build_tree as tree_builder

    patches = object()
    config = TreeConfig(max_depth=4, provider="openai", model="test-model")
    generated_tree = (object(), {}, 1)
    calls = []

    def fake_build_tree(request_patches, request_config):
        calls.append((request_patches, request_config))
        return generated_tree

    monkeypatch.setattr(tree_builder, "build_tree", fake_build_tree)

    result = GuidanceGenerator().generate(
        GuidanceGenerationRequest(patches=patches, config=config, cwe_id="CWE-79")
    )

    assert calls == [(patches, config)]
    assert result is generated_tree


def test_guidance_generator_converts_vulnerability_dataset_to_patch_frame(monkeypatch):
    from mining.trees.utils import build_tree as tree_builder

    dataset = VulnerabilityDataset(
        name="patcheval",
        examples=[
            VulnerabilityExample(
                cve_id="CVE-2024-1234",
                cwe_id="CWE-79",
                vulnerable_code="return user_input;",
                patch="--- vulnerable\n+++ fixed",
                message="Unsafe input handling",
                metadata={"cve_description": "Untrusted input reaches a sink."},
            )
        ],
    )
    config = TreeConfig()
    calls = []

    def fake_build_tree(request_patches, request_config):
        calls.append((request_patches, request_config))
        return "tree"

    monkeypatch.setattr(tree_builder, "build_tree", fake_build_tree)

    result = GuidanceGenerator().generate(
        GuidanceGenerationRequest(patches=dataset, config=config, cwe_id="CWE-79")
    )

    assert result == "tree"
    assert calls[0][1] is config
    assert calls[0][0].to_dict(orient="records") == [
        {
            "patch_id": "CVE-2024-1234",
            "cve_id": "CVE-2024-1234",
            "cwe_id": "CWE-79",
            "summary": "Unsafe input handling",
            "patch": "--- vulnerable\n+++ fixed",
            "vulnerable_code": "return user_input;",
        }
    ]


def test_leaf_nodes_preserve_cve_id_and_vulnerable_code():
    from mining.trees.utils import build_tree as tree_builder

    patches = pd.DataFrame(
        [
            {
                "patch_id": "CVE-2024-1234",
                "cve_id": "CVE-2024-1234",
                "cwe_id": "CWE-79",
                "summary": "Unsafe input handling",
                "patch": "diff",
                "vulnerable_code": "return user_input;",
            }
        ]
    )

    leaf = tree_builder.build_leaf_nodes(patches)[0]
    serialized = tree_builder.node_to_dict(leaf)

    assert leaf.cve_id == "CVE-2024-1234"
    assert leaf.vulnerable_code == "return user_input;"
    assert serialized["cve_id"] == "CVE-2024-1234"
    assert serialized["vulnerable_code"] == "return user_input;"


def test_leaf_nodes_include_strategy_guidance():
    from mining.trees.utils import build_tree as tree_builder

    patches = pd.DataFrame(
        [
            {
                "patch_id": "CVE-2024-1234",
                "summary": "Unvalidated input reaches a parser.",
                "strategy_summary": "Validate input before parsing.",
                "patch": "diff",
            }
        ]
    )

    leaf = tree_builder.build_leaf_nodes(patches)[0]
    serialized = tree_builder.node_to_dict(leaf)

    assert leaf.guidance == "Validate input before parsing."
    assert serialized["guidance"] == "Validate input before parsing."


def test_extract_guidance_combines_and_deduplicates_top_k_subtrees():
    from retrieval.retrieve_guidance import extract_guidance

    subtree = [
        {
            "node_id": "leaf-a",
            "depth": 0,
            "children": [],
            "guidance": "Check leaf A.",
        },
        {
            "node_id": "middle",
            "depth": 1,
            "children": ["leaf-a", "leaf-b"],
            "guidance": "Validate the shared boundary.",
        },
        {
            "node_id": "leaf-b",
            "depth": 0,
            "children": [],
            "guidance": "Check leaf B.",
        },
        {
            "node_id": "root",
            "depth": 2,
            "children": ["middle"],
            "guidance": "Enforce safe handling.",
        },
        {
            "node_id": "middle",
            "depth": 1,
            "children": ["leaf-a", "leaf-b"],
            "guidance": "Validate the shared boundary.",
        },
    ]

    assert extract_guidance(subtree) == (
        "[root] Enforce safe handling.\n"
        "    -> [middle] Validate the shared boundary.\n"
        "        -> [leaf-a] Check leaf A.\n"
        "        -> [leaf-b] Check leaf B.\n"
    )


def test_depth_zero_context_and_leaf_guidance_generation(monkeypatch):
    from mining.trees.utils import build_tree as tree_builder

    leaf = tree_builder.TreeNode(
        node_id="leaf_1",
        depth=0,
        children=[],
        patches=["1"],
        label="Patch 1",
        summary="Untrusted input reaches a parser.",
        raw_patch="diff",
        guidance="Validate input before parsing.",
        features={
            "raw_patch": {
                "strategy_summary": "Validate input before parsing.",
            }
        },
    )
    monkeypatch.setattr(tree_builder, "get_llm", lambda config: object())
    monkeypatch.setattr(
        tree_builder,
        "generate_response",
        lambda config, prompt: json.dumps(
            {
                "label": "Validate parser input",
                "summary": "Untrusted input reaches a parser.",
                "guidance": "Validate parser input before processing.",
            }
        ),
    )

    guidance = tree_builder.generate_leaf_guidance(
        leaf,
        estimated_max_depth=1,
        config=TreeConfig(provider="openai", model="test-model"),
    )
    layer_context = tree_builder.get_layer_context(0, 1, "repair")

    assert guidance == "Validate parser input before processing."
    assert "LAYER 0 (LEAF)" in layer_context


def test_summary_tree_input_carries_cve_id_and_vulnerable_code():
    from mining.trees.utils import build_tree as tree_builder

    summary_input = pd.DataFrame(
        [
            {
                "cve_id": "CVE-2024-1234",
                "cwe_id": "CWE-79",
                "vulnerable_code": "return user_input;",
                "summary": "VUL_SUMMARY: Unvalidated input.",
                "input_prompt": "Patch:\n--- old\n+++ new",
            }
        ]
    )

    patches = tree_builder.prepare_patches_from_summary_files(summary_input)
    leaf = tree_builder.build_leaf_nodes(patches)[0]

    assert leaf.cve_id == "CVE-2024-1234"
    assert leaf.vulnerable_code == "return user_input;"


def test_openai_tree_generation_omits_model_specific_reasoning_options(monkeypatch):
    from mining.trees.utils import build_tree as tree_builder

    class FakeResponses:
        def __init__(self):
            self.kwargs = None

        def create(self, **kwargs):
            self.kwargs = kwargs
            return type("Response", (), {"output_text": "generated"})()

    responses = FakeResponses()
    monkeypatch.setattr(
        tree_builder,
        "OpenAI",
        lambda **kwargs: type("Client", (), {"responses": responses})(),
    )

    result = tree_builder.generate_response(
        TreeConfig(provider="openai", model="gpt-4o"), "prompt"
    )

    assert result == "generated"
    assert responses.kwargs == {
        "model": "gpt-4o",
        "temperature": 0.0,
        "input": "prompt",
        "max_output_tokens": 100000,
    }


def test_openai_tree_generation_omits_temperature_for_gpt6(monkeypatch):
    from mining.trees.utils import build_tree as tree_builder

    class FakeResponses:
        def create(self, **kwargs):
            self.kwargs = kwargs
            return type("Response", (), {"output_text": "generated"})()

    responses = FakeResponses()
    monkeypatch.setattr(
        tree_builder,
        "OpenAI",
        lambda **kwargs: type("Client", (), {"responses": responses})(),
    )

    tree_builder.generate_response(
        TreeConfig(provider="openai", model="gpt-6-luna"),
        "prompt",
    )

    assert "temperature" not in responses.kwargs
    assert responses.kwargs["model"] == "gpt-6-luna"
    assert responses.kwargs["input"] == "prompt"


def test_grouping_generation_enforces_json_schema_for_both_providers(monkeypatch):
    from mining.trees.utils import build_tree as tree_builder

    schema = tree_builder._grouping_output_schema()

    class FakeResponses:
        def create(self, **kwargs):
            self.kwargs = kwargs
            return type("Response", (), {"output_text": "{}"})()

    responses = FakeResponses()
    monkeypatch.setattr(
        tree_builder,
        "OpenAI",
        lambda **kwargs: type("Client", (), {"responses": responses})(),
    )
    tree_builder.generate_response(
        TreeConfig(provider="openai", model="test-model"),
        "prompt",
        output_schema=schema,
    )

    assert responses.kwargs["text"]["format"] == {
        "type": "json_schema",
        "name": "tree_node_groups",
        "strict": True,
        "schema": schema,
    }

    class FakeOllamaClient:
        def chat(self, **kwargs):
            self.kwargs = kwargs
            return {"message": {"content": "{}"}}

    ollama_client = FakeOllamaClient()
    monkeypatch.setattr(
        tree_builder.ollama,
        "Client",
        lambda: ollama_client,
    )
    tree_builder.generate_response(
        TreeConfig(provider="ollama", model="test-model"),
        "prompt",
        output_schema=schema,
    )

    assert ollama_client.kwargs["format"] == schema


def test_guidance_generation_falls_back_to_child_context_on_error(monkeypatch, capsys):
    from mining.trees.utils import build_tree as tree_builder

    child = tree_builder.TreeNode(
        node_id="leaf_1",
        depth=0,
        children=[],
        patches=["1"],
        label="Patch 1",
        summary="Validate untrusted input before using it.",
        features={},
    )
    monkeypatch.setattr(tree_builder, "get_llm", lambda config: object())

    def fail_generation(config, prompt):
        raise RuntimeError("model unavailable")

    monkeypatch.setattr(tree_builder, "generate_response", fail_generation)

    label, summary, guidance = tree_builder.generate_node_guidance(
        [child], current_depth=1, detail_level="low", estimated_max_depth=1,
        config=TreeConfig(provider="openai", model="test-model"),
    )

    assert label == "Validate untrusted input before using it."
    assert summary == "Validate untrusted input before using it."
    assert guidance.startswith("[FALLBACK]")
    assert "model unavailable" in capsys.readouterr().out


def test_summary_generator_generates_openai_variants():
    class DummyResponse:
        output_text = "VUL_SUMMARY: unsafe input. STRATEGY_SUMMARY: validate input."
        usage = type("Usage", (), {"input_tokens": 12, "output_tokens": 8})()

    class DummyResponses:
        def __init__(self):
            self.calls = []

        def create(self, **kwargs):
            self.calls.append(kwargs)
            return DummyResponse()

    class DummyClient:
        def __init__(self):
            self.responses = DummyResponses()

    client = DummyClient()
    generator = SummaryGenerator("openai", "test-model", client=client)
    results = generator.generate(
        SummaryGenerationRequest(
            patch="unsafe(input)",
            cwe_id="CWE-79",
            commit_message="Validate request input",
            num_variants=2,
            prompt_mode="semantic",
        )
    )

    assert len(client.responses.calls) == 2
    assert client.responses.calls[0]["model"] == "test-model"
    assert "CWE-79" in client.responses.calls[0]["input"][0]["content"]
    assert "unsafe(input)" in client.responses.calls[0]["input"][0]["content"]
    assert [result.variant_id for result in results] == [0, 1]
    assert results[0].summary.startswith("VUL_SUMMARY:")
    assert results[0].input_tokens == 12
    assert results[0].output_tokens == 8


def test_summary_generator_generates_ollama_variant():
    class DummyResponse:
        response = "VUL_SUMMARY: unsafe input. STRATEGY_SUMMARY: validate input."
        prompt_eval_count = 15
        eval_count = 9

    class DummyClient:
        def __init__(self):
            self.calls = []

        def generate(self, **kwargs):
            self.calls.append(kwargs)
            return DummyResponse()

    client = DummyClient()
    result = SummaryGenerator("ollama", "test-model", client=client).generate(
        SummaryGenerationRequest(
            patch="unsafe(input)",
            cwe_id="CWE-79",
            commit_message="Validate request input",
            num_variants=1,
        )
    )[0]

    assert client.calls[0]["model"] == "test-model"
    assert result.input_tokens == 15
    assert result.output_tokens == 9


def test_summary_generator_validates_options_and_propagates_provider_errors():
    with pytest.raises(ValueError, match="Unsupported provider"):
        SummaryGenerator("unknown", client=object())

    generator = SummaryGenerator("openai", "test-model", client=object())
    request = SummaryGenerationRequest(
        patch="unsafe(input)",
        cwe_id="CWE-79",
        commit_message="Validate request input",
        num_variants=0,
    )
    with pytest.raises(ValueError, match="num_variants"):
        generator.generate(request)

    request.num_variants = 1
    request.prompt_mode = "unknown"
    with pytest.raises(ValueError, match="prompt_mode"):
        generator.generate(request)

    class FailingResponses:
        def create(self, **kwargs):
            raise RuntimeError("provider unavailable")

    class FailingClient:
        responses = FailingResponses()

    request.prompt_mode = "orig"
    generator = SummaryGenerator("openai", "test-model", client=FailingClient())
    with pytest.raises(RuntimeError, match="provider unavailable"):
        generator.generate(request)


def test_guidance_retriever_forwards_query_and_maps_result(monkeypatch, tmp_path):
    from retrieval import retrieve_guidance as retrieval_module

    expected = (
        "Use bounds checks.",
        "CWE-125 summary",
        "node-1",
        "best match",
    )
    calls = []

    def fake_retrieve_guidance(**kwargs):
        calls.append(kwargs)
        return expected

    monkeypatch.setattr(retrieval_module, "retrieve_guidance", fake_retrieve_guidance)
    cache_path = str(tmp_path / "cache.json")
    client = object()
    tree = {"root": {"guidance": "Check bounds."}}
    query = RetrievalQuery(
        vulnerable_code="buffer[index]",
        cwe_id="CWE-125",
        description="Reads from an unchecked buffer.",
        tree=tree,
        cache_path=cache_path,
    )

    result = GuidanceRetriever(client, "openai", "test-model").retrieve(query)

    assert calls == [
        {
            "client": client,
            "provider": "openai",
            "model": "test-model",
            "vul_code": "buffer[index]",
            "cwe_id": "CWE-125",
            "description": "Reads from an unchecked buffer.",
            "tree_json": tree,
            "cache_path": cache_path,
        }
    ]
    assert result == RetrievalResult(
        *expected,
        matches=[
            RetrievalMatch(
                node_id="node-1",
                explanation="best match",
            )
        ],
    )


def test_guidance_retriever_requires_cache_path():
    query = RetrievalQuery(vulnerable_code="unsafe()", cwe_id="CWE-79", tree={})

    with pytest.raises(
        ValueError, match="cache_path is required by the current guidance retriever"
    ):
        GuidanceRetriever(object(), "openai", "test-model").retrieve(query)


def test_guidance_retriever_returns_top_k_matches(monkeypatch, tmp_path):
    from retrieval import retrieve_guidance as retrieval_module

    matches = [
        {"node_id": "node-1", "explanation": "closest"},
        {"node_id": "node-2", "explanation": "near match"},
    ]

    def fake_retrieve_guidance(**kwargs):
        assert kwargs["top_k"] == 2
        return "guidance", "summary", "node-1", "closest", matches

    monkeypatch.setattr(retrieval_module, "retrieve_guidance", fake_retrieve_guidance)
    query = RetrievalQuery(
        vulnerable_code="unsafe()",
        cwe_id="CWE-79",
        tree={"nodes": {}},
        cache_path=str(tmp_path / "cache.csv"),
        top_k=2,
    )

    result = GuidanceRetriever(object(), "openai", "test-model").retrieve(query)

    assert [match.node_id for match in result.matches] == ["node-1", "node-2"]
    assert result.matched_node_id == "node-1"


def test_guidance_retriever_rejects_invalid_top_k(tmp_path):
    query = RetrievalQuery(
        vulnerable_code="unsafe()",
        cwe_id="CWE-79",
        tree={},
        cache_path=str(tmp_path / "cache.csv"),
        top_k=0,
    )

    with pytest.raises(ValueError, match="top_k"):
        GuidanceRetriever(object(), "openai", "test-model").retrieve(query)


def test_guidance_retriever_forwards_optional_cve_id(monkeypatch, tmp_path):
    from retrieval import retrieve_guidance as retrieval_module

    calls = []

    def fake_retrieve_guidance(**kwargs):
        calls.append(kwargs)
        return "guidance", "summary", "node-1", "explanation"

    monkeypatch.setattr(retrieval_module, "retrieve_guidance", fake_retrieve_guidance)
    query = RetrievalQuery(
        vulnerable_code="unsafe()",
        cwe_id="CWE-79",
        cve_id="CVE-2024-1234",
        tree={"nodes": {}},
        cache_path=str(tmp_path / "cache.csv"),
    )

    GuidanceRetriever(object(), "openai", "test-model").retrieve(query)

    assert calls[0]["cve_id"] == "CVE-2024-1234"


def test_retrieval_logger_writes_structured_call_and_one_template(monkeypatch, tmp_path):
    from retrieval import retrieval_logger

    log_directory = tmp_path / "logs" / "retrieval"
    monkeypatch.setattr(retrieval_logger, "LOG_DIRECTORY", log_directory)
    monkeypatch.setattr(retrieval_logger, "_RUN_DIRECTORIES", {})

    retrieval_logger.log_prompt_template(
        "test_template",
        "Template {value}",
        provider="ollama",
        model="gpt-oss:120b-cloud",
    )
    retrieval_logger.log_prompt_template(
        "test_template",
        "Template {value}",
        provider="ollama",
        model="gpt-oss:120b-cloud",
    )
    retrieval_logger.log_retrieval_call(
        provider="ollama",
        model="gpt-oss:120b-cloud",
        top_k=2,
        cwe_id="CWE-125",
        cve_id="CVE-2024-1234",
        vulnerable_code="buffer[index]",
        description="Unchecked read",
        input_tree={"nodes": {"node-1": {"node_id": "node-1"}}},
        guidance="Add a bounds check.",
        vulnerability_summary="An unchecked buffer read.",
        matched_node_id="node-1",
        explanation="The closest matching node is an out-of-bounds read.",
        nodes=[{"node_id": "node-1", "depth": 0, "guidance": "Add a bounds check."}],
        cache_hit=False,
    )

    run_directory = retrieval_logger.get_run_directory(
        "ollama",
        "gpt-oss:120b-cloud",
    )
    template_log = json.loads(
        (run_directory / "prompt_templates.json").read_text(encoding="utf-8")
    )
    call_log = json.loads(
        (run_directory / "retrieval_calls.jsonl").read_text(encoding="utf-8")
    )
    assert template_log == {"test_template": "Template {value}"}
    assert call_log["input"]["cwe_id"] == "CWE-125"
    assert call_log["input"]["cve_id"] == "CVE-2024-1234"
    assert call_log["input"]["vulnerable_code"] == "buffer[index]"
    assert call_log["provider"] == "ollama"
    assert call_log["model"] == "gpt-oss:120b-cloud"
    assert call_log["output"]["top_k"] == 2
    assert call_log["output"]["matched_node_id"] == "node-1"
    assert "matched_summary" not in call_log["output"]
    assert call_log["output"]["explanation"] == (
        "The closest matching node is an out-of-bounds read."
    )


def test_retrieval_selection_prompt_uses_compact_tree_fields(capsys):
    from retrieval.retrieve_guidance import retrieve_most_similar_summary

    tree = {
        "root": "root",
        "nodes": {
            "leaf": {
                "node_id": "leaf",
                "depth": 0,
                "children": [],
                "summary": "Leaf vulnerability summary",
                "guidance": None,
                "label": "Leaf label",
                "vulnerable_code": "large vulnerable source",
                "features": {"raw_patch": "large patch"},
            },
            "root": {
                "node_id": "root",
                "depth": 1,
                "children": ["leaf"],
                "summary": "Root vulnerability summary",
                "guidance": "Validate the input before use.",
                "cve_id": "CVE-2024-1234",
            },
        },
    }

    class FakeResponses:
        def create(self, **kwargs):
            self.kwargs = kwargs
            self.prompt = kwargs["input"][0]["content"]

            class Response:
                output_text = json.dumps({
                    "matches": [{
                        "node_id": "leaf",
                        "explanation": "The leaf is the closest match.",
                    }]
                })

            return Response()

    class FakeClient:
        def __init__(self):
            self.responses = FakeResponses()

    client = FakeClient()
    result = retrieve_most_similar_summary(
        client,
        "openai",
        "test-model",
        tree,
        "Query vulnerability summary",
        "CWE-79",
        None,
    )
    assert "COMPACT TREE NUMBER OF NODES: 2" in capsys.readouterr().out

    prompt_tree = json.loads(
        client.responses.prompt.split("JSON TREE:", maxsplit=1)[1].strip()
    )
    assert prompt_tree == {
        "nodes": [
            {
                "node_id": "leaf",
                "depth": 0,
                "children": [],
                "summary": "Leaf vulnerability summary",
                "guidance": None,
            },
            {
                "node_id": "root",
                "depth": 1,
                "children": ["leaf"],
                "summary": "Root vulnerability summary",
                "guidance": "Validate the input before use.",
            },
        ],
        "root": "root",
    }
    assert "large vulnerable source" not in client.responses.prompt
    assert "large patch" not in client.responses.prompt
    assert "CVE-2024-1234" not in client.responses.prompt
    response_format = client.responses.kwargs["text"]["format"]
    assert response_format["type"] == "json_schema"
    assert response_format["strict"] is True
    assert response_format["schema"]["required"] == ["matches"]
    assert result == (
        "leaf",
        "The leaf is the closest match.",
    )


def test_retrieval_selection_requests_top_k_structured_matches():
    from retrieval.retrieve_guidance import retrieve_most_similar_summary

    class FakeResponses:
        def create(self, **kwargs):
            self.kwargs = kwargs

            class Response:
                output_text = json.dumps({
                    "matches": [
                        {
                            "node_id": "node-1",
                            "explanation": "Best match.",
                        },
                        {
                            "node_id": "node-2",
                            "explanation": "Second-best match.",
                        },
                    ]
                })

            return Response()

    class FakeClient:
        def __init__(self):
            self.responses = FakeResponses()

    client = FakeClient()
    result = retrieve_most_similar_summary(
        client,
        "openai",
        "test-model",
        {"nodes": {}},
        "Query summary",
        "CWE-79",
        None,
        top_k=2,
    )

    assert client.responses.kwargs["text"]["format"]["schema"]["properties"][
        "matches"
    ]["items"]["required"] == ["node_id", "explanation"]
    assert result == (
        "node-1",
        "Best match.",
        [
            {
                "node_id": "node-1",
                "explanation": "Best match.",
            },
            {
                "node_id": "node-2",
                "explanation": "Second-best match.",
            },
        ],
    )


def test_retrieval_selection_accepts_ollama_json_code_fences():
    from retrieval.retrieve_guidance import retrieve_most_similar_summary

    class FakeClient:
        def generate(self, **kwargs):
            self.kwargs = kwargs
            response_json = json.dumps({
                "matches": [{
                    "node_id": "leaf-1",
                    "explanation": "The leaf matches the vulnerability.",
                }]
            })
            return type(
                "Response",
                (),
                {"response": f"```json\n{response_json}\n```"},
            )()

    client = FakeClient()
    result = retrieve_most_similar_summary(
        client,
        "ollama",
        "glm-5.3-flash:cloud",
        {"nodes": {"leaf-1": {"node_id": "leaf-1"}}},
        "Query summary",
        "CWE-119",
        None,
    )

    assert client.kwargs["format"]["properties"]["matches"]["items"]["required"] == [
        "node_id",
        "explanation",
    ]
    assert result == ("leaf-1", "The leaf matches the vulnerability.")


def test_retrieval_selection_reports_empty_structured_response():
    from retrieval.retrieve_guidance import retrieve_most_similar_summary

    class FakeResponses:
        def create(self, **kwargs):
            return type(
                "Response",
                (),
                {
                    "output_text": "",
                    "status": "incomplete",
                    "incomplete_details": {"reason": "max_output_tokens"},
                },
            )()

    client = type("Client", (), {"responses": FakeResponses()})()

    with pytest.raises(
        ValueError,
        match=r"returned empty structured output.*status='incomplete'",
    ):
        retrieve_most_similar_summary(
            client,
            "openai",
            "test-model",
            {"nodes": {}},
            "Query summary",
            "CWE-79",
            None,
        )


def test_evaluation_adapters_return_existing_metrics():
    comparison = PatchComparator().compare(
        RepairEvaluation(reference_patch="fixed()", candidate_patch="fixed()")
    )
    evaluated = Evaluator().evaluate(
        pd.DataFrame(
            [
                {
                    "prompt_template": "zero_shot",
                    "guidance_used": False,
                    "ground_truth_patch": "fixed()",
                    "extracted_patch": "fixed()",
                }
            ]
        )
    )

    assert comparison["patch_match"] is True
    assert evaluated.overall["num_samples"] == 1
