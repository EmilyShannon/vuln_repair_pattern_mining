import json

from scripts.check_tree_directory_retrieval import run_tree_directory
from vulnrepair.retrieval import RetrievalQuery, RetrievalResult


def _write_tree(path, cve_id, code):
    path.parent.mkdir(parents=True)
    path.write_text(
        json.dumps(
            {
                "nodes": {
                    "leaf": {
                        "node_id": "leaf",
                        "depth": 0,
                        "children": [],
                        "cve_id": cve_id,
                        "vulnerable_code": code,
                    },
                    "root": {
                        "node_id": "root",
                        "depth": 1,
                        "children": ["leaf"],
                        "cve_id": None,
                    },
                }
            }
        ),
        encoding="utf-8",
    )


def test_directory_runner_queries_each_tree_and_matches_cve_on_returned_path(
    tmp_path,
):
    tree_dir = tmp_path / "trees"
    first_tree = tree_dir / "CWE-79" / "variant_0" / "tree.json"
    second_tree = tree_dir / "CWE-125" / "variant_0" / "tree.json"
    _write_tree(first_tree, "CVE-2024-1234", "unsafe(input)")
    _write_tree(second_tree, "CVE-2024-5678", "buffer[index]")

    class FakeRetriever:
        def __init__(self):
            self.queries = []

        def retrieve(self, query):
            self.queries.append(query)
            return RetrievalResult("", "", "", "leaf", "")

    retriever = FakeRetriever()
    cache_dir = tmp_path / "cache"
    exit_code = run_tree_directory(tree_dir, retriever, cache_dir=cache_dir)

    assert exit_code == 0
    assert len(retriever.queries) == 2
    assert all(isinstance(query, RetrievalQuery) for query in retriever.queries)
    assert {query.cwe_id for query in retriever.queries} == {"CWE-79", "CWE-125"}
    assert {query.vulnerable_code for query in retriever.queries} == {
        "unsafe(input)",
        "buffer[index]",
    }
    assert len({query.cache_path for query in retriever.queries}) == 2


def test_directory_runner_fails_when_returned_path_has_different_cve(tmp_path):
    tree_dir = tmp_path / "trees"
    tree_path = tree_dir / "CWE-79" / "variant_0" / "tree.json"
    tree_path.parent.mkdir(parents=True)
    tree_path.write_text(
        json.dumps(
            {
                "nodes": {
                    "expected": {
                        "node_id": "expected",
                        "depth": 0,
                        "children": [],
                        "cve_id": "CVE-2024-1234",
                        "vulnerable_code": "unsafe(input)",
                    },
                    "other": {
                        "node_id": "other",
                        "depth": 0,
                        "children": [],
                        "cve_id": "CVE-2024-5678",
                        "vulnerable_code": "other(input)",
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    class WrongNodeRetriever:
        def retrieve(self, query):
            return RetrievalResult("", "", "", "other", "")

    assert run_tree_directory(tree_dir, WrongNodeRetriever()) == 1
