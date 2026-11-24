"""Retrieval request and response objects."""

from dataclasses import dataclass, field


@dataclass
class RetrievalMatch:
    summary: str | None
    node_id: str | None
    explanation: str | None


@dataclass
class RetrievalQuery:
    vulnerable_code: str
    cwe_id: str
    tree: dict
    description: str | None = None
    cache_path: str | None = None
    cve_id: str | None = None
    top_k: int = 1


@dataclass
class RetrievalResult:
    guidance: str
    vulnerability_summary: str
    matched_summary: str | None
    matched_node_id: str | None
    explanation: str | None
    matches: list[RetrievalMatch] = field(default_factory=list)

    @property
    def matched_nodes(self) -> list[RetrievalMatch]:
        return self.matches

    @property
    def top_k_nodes(self) -> list[RetrievalMatch]:
        return self.matches

