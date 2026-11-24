"""Compatibility adapter around the current LLM-based guidance retriever."""

from .models import RetrievalQuery, RetrievalResult


class GuidanceRetriever:
    def __init__(self, client, provider: str, model: str):
        self.client = client
        self.provider = provider
        self.model = model

    def retrieve(self, query: RetrievalQuery) -> RetrievalResult:
        if query.cache_path is None:
            raise ValueError("cache_path is required by the current guidance retriever")
        if isinstance(query.top_k, bool) or not isinstance(query.top_k, int) or query.top_k < 1:
            raise ValueError("top_k must be a positive integer")
        from retrieval.retrieve_guidance import retrieve_guidance
        retrieval_kwargs = {
            "client": self.client,
            "provider": self.provider,
            "model": self.model,
            "vul_code": query.vulnerable_code,
            "cwe_id": query.cwe_id,
            "description": query.description,
            "tree_json": query.tree,
            "cache_path": query.cache_path,
        }
        if query.cve_id is not None:
            retrieval_kwargs["cve_id"] = query.cve_id
        if query.top_k != 1:
            retrieval_kwargs["top_k"] = query.top_k
        retrieved = retrieve_guidance(
            **retrieval_kwargs
        )
        guidance, summary, matched, node_id, explanation = retrieved[:5]
        matches = []
        if len(retrieved) > 5:
            from .models import RetrievalMatch

            matches = [
                RetrievalMatch(
                    summary=match["summary"],
                    node_id=match["node_id"],
                    explanation=match["explanation"],
                )
                for match in retrieved[5]
            ]
        elif node_id:
            matches = [
                RetrievalMatch(
                    summary=matched,
                    node_id=node_id,
                    explanation=explanation,
                )
            ]
        return RetrievalResult(
            guidance,
            summary,
            matched,
            node_id,
            explanation,
            matches,
        )

