from openai import OpenAI
from ollama import Client as OllamaClient
from typing import Any, Optional
from dotenv import load_dotenv
from argparse import ArgumentParser
import json
import os
import pandas as pd

from retrieval.retrieval_logger import log_prompt_template, log_retrieval_call


VULNERABLE_CODE_SUMMARY_TEMPLATE = """
        Generate a concise vulnerability summary for this vulnerable code, at the appropriate level of detail. Return ONLY the summary, without any additional explanation or formatting.

        DETAIL: {detail_level}
        - Describe the vulnerability at the appropriate level of abstraction.
        - Focus on the underlying weakness, conditions, and impact.
        - Avoid programming language constructs, specific API names, or overly procedural steps.

        VULNERABLE CODE:
        {code}

        CWE ID: {cwe_id}
        DESCRIPTION: {description}

        """

SIMILAR_NODE_SELECTION_TEMPLATE = """
        Given the following vulnerability summary and CWE description, find the most similar node in the provided JSON tree, using its summary.

        The tree includes node IDs, depths, and child IDs to show its structure. Each node's summary is its vulnerability summary; use summaries and guidance to compare the nodes. Return the node ID exactly as shown.

        Return a JSON object with a "matches" array containing exactly {top_k} objects,
        ranked from best to worst. Do not wrap the JSON in Markdown fences.
        Each object must contain:
        - "node_id": the selected node's exact ID
        - "explanation": why this node matches the vulnerability

        VULNERABILITY SUMMARY:
        {vuln_code_summary}
        CWE ID: {cwe_id}
        DESCRIPTION: {description}
        JSON TREE:
        {compact_tree}
        """


def _similar_node_output_schema() -> dict:
    """Define the structured response expected from the node-selection prompt."""
    return {
        "type": "object",
        "properties": {
            "matches": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "node_id": {"type": "string"},
                        "explanation": {"type": "string"},
                    },
                    "required": ["node_id", "explanation"],
                    "additionalProperties": False,
                },
            },
        },
        "required": ["matches"],
        "additionalProperties": False,
    }


def _strip_json_code_fence(output: str) -> str:
    lines = output.strip().splitlines()
    if (
        len(lines) >= 3
        and lines[0].strip().startswith("```")
        and lines[-1].strip() == "```"
    ):
        return "\n".join(lines[1:-1]).strip()
    return output.strip()


def extract_ollama_response(response: Any) -> str:
    if response is None:
        return ""
    if isinstance(response, str):
        return response.strip()
    if isinstance(response, dict):
        if "response" in response and isinstance(response["response"], str):
            return response["response"].strip()
        if "message" in response:
            return extract_ollama_response(response["message"])
        if "content" in response and isinstance(response["content"], str):
            return response["content"].strip()
        if "content" in response and isinstance(response["content"], list):
            parts = []
            for item in response["content"]:
                if isinstance(item, dict):
                    if isinstance(item.get("text"), str):
                        parts.append(item["text"])
                    elif isinstance(item.get("content"), str):
                        parts.append(item["content"])
            if parts:
                return "\n".join(parts).strip()
    if hasattr(response, "response"):
        return extract_ollama_response(getattr(response, "response"))
    if hasattr(response, "message"):
        return extract_ollama_response(getattr(response, "message"))
    if hasattr(response, "content"):
        return extract_ollama_response(getattr(response, "content"))
    return str(response).strip()

def process_vulnerable_code(client, provider, model, code: str, cwe_id: str, detail_level: Optional[str], description: Optional[str]):
    # Generate a summary of the vulnerable code 
    log_prompt_template(
        "vulnerable_code_summary",
        VULNERABLE_CODE_SUMMARY_TEMPLATE,
        provider=provider,
        model=model,
    )
    prompt = VULNERABLE_CODE_SUMMARY_TEMPLATE.format(
        detail_level=(detail_level or "").upper(),
        code=code,
        cwe_id=cwe_id,
        description=description,
    )
    if provider == "openai":
        response = client.responses.create(
            model=model,
            input=[{"role": "user", "content": prompt}],
        )
        return response.output_text.strip()
    elif provider == "ollama":
        try:
            response = client.generate(model=model, prompt=prompt)
        except Exception as exc:
            return f"[ollama error: {exc}]"
        return extract_ollama_response(response)
    else:
        raise ValueError(f"Unsupported provider: {provider}")
    return response.output_text.strip()


def _retrieval_tree_representation(tree: dict) -> dict:
    """Keep only the tree structure, vulnerability summaries, and guidance."""
    nodes = tree.get("nodes")
    if not isinstance(nodes, dict):
        raise ValueError("Tree must contain a 'nodes' object")

    compact_nodes = []
    for node_key, node in nodes.items():
        if not isinstance(node, dict):
            raise ValueError(f"Tree node {node_key!r} must be an object")

        compact_node = {"node_id": node.get("node_id", node_key)}
        for field in ("depth", "children"):
            if field in node:
                compact_node[field] = node[field]
        if "summary" in node:
            compact_node["summary"] = node["summary"]
        if "guidance" in node:
            compact_node["guidance"] = node["guidance"]
        compact_nodes.append(compact_node)

    representation = {"nodes": compact_nodes}
    if "root" in tree:
        representation["root"] = tree["root"]
    return representation


def retrieve_most_similar_summary(
    client,
    provider,
    model,
    tree: dict,
    vuln_code_summary: str,
    cwe_id: str,
    description: Optional[str],
    top_k: int = 1,
):
    if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 1:
        raise ValueError("top_k must be a positive integer")
    compact_tree_data = _retrieval_tree_representation(tree)
    compact_tree = json.dumps(
        compact_tree_data,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    # show shape of compact_tree for debugging
    print(f"COMPACT TREE NUMBER OF NODES: {len(compact_tree_data['nodes'])}")
    # print(f"COMPACT TREE: {compact_tree}")
    log_prompt_template(
        "similar_node_selection",
        SIMILAR_NODE_SELECTION_TEMPLATE,
        provider=provider,
        model=model,
    )
    prompt = SIMILAR_NODE_SELECTION_TEMPLATE.format(
        vuln_code_summary=vuln_code_summary,
        cwe_id=cwe_id,
        description=description,
        compact_tree=compact_tree,
        top_k=top_k,
    )
    output_schema = _similar_node_output_schema()

    if provider == "openai":
        response = client.responses.create(
            model=model,
            input=[{"role": "user", "content": prompt}],
            text={
                "format": {
                    "type": "json_schema",
                    "name": "similar_node_matches",
                    "strict": True,
                    "schema": output_schema,
                }
            },
        )
        output = response.output_text.strip()
    elif provider == "ollama":
        response = client.generate(
            model=model,
            prompt=prompt,
            format=output_schema,
        )
        output = extract_ollama_response(response)
    else:
        raise ValueError(f"Unsupported provider: {provider}")
    output = _strip_json_code_fence(output)
    if not output:
        status = getattr(response, "status", None)
        incomplete_details = getattr(response, "incomplete_details", None)
        done_reason = getattr(response, "done_reason", None)
        raise ValueError(
            f"{provider} model {model} returned empty structured output "
            f"(status={status!r}, incomplete_details={incomplete_details!r}, "
            f"done_reason={done_reason!r})"
        )
    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"{provider} model {model} returned invalid node-selection JSON: "
            f"{output[:200]!r}"
        ) from exc
    if not isinstance(data, dict) or not isinstance(data.get("matches"), list):
        raise ValueError("Node-selection response must contain a 'matches' array")
    matches = data["matches"]
    if len(compact_tree_data["nodes"]) >= top_k and len(matches) != top_k:
        raise ValueError(
            f"Node-selection response returned {len(matches)} matches; expected {top_k}"
        )
    for match in matches:
        if not isinstance(match, dict) or not all(
            isinstance(match.get(field), str)
            for field in ("node_id", "explanation")
        ):
            raise ValueError(
                "Each node-selection match must contain string node_id and "
                "explanation fields"
            )

    first = matches[0]
    if top_k == 1:
        return first["node_id"], first["explanation"]
    return first["node_id"], first["explanation"], matches


def retrieve_subtree(node_id: str, tree: dict):
    nodes = []
    most_similar_node = None
    # We already have the most similar node id, find the node
    for node in tree["nodes"].values():
        if node["node_id"] == node_id:
            most_similar_node = node
            nodes.append(node)
            break
    # Go up the tree until we reach the root, adding each parent node to the subtree
    if most_similar_node is not None:
        depth = most_similar_node["depth"]
        parent_node = retrieve_parent(depth, tree, most_similar_node["node_id"])
        # print(f"Parent node of most similar node (ID: {most_similar_node['node_id']}): {parent_node}    ")
        while parent_node is not None:
            nodes.append(parent_node)
            most_similar_node = parent_node
            depth += 1
            parent_node = retrieve_parent(depth, tree, most_similar_node["node_id"])
         
    return nodes

    
def retrieve_parent(depth: int, tree: dict, child_node_id: str):
    parent_node = None
    parent_depth = depth + 1
    # Assuming tree["nodes"] is a dict here based on the .values() usage above
    for node in tree["nodes"].values():
        if node["depth"] == parent_depth and child_node_id in node["children"]:
            parent_node = node
            break
    return parent_node


def extract_guidance(subtree: list):
    """Format deduplicated guidance as a depth-aware tree."""
    nodes_by_id = {}
    for node in subtree:
        if not isinstance(node, dict):
            continue
        node_id = node.get("node_id")
        if node_id is None:
            continue
        nodes_by_id[str(node_id)] = node

    if not nodes_by_id:
        return ""

    # Only retained nodes should participate in child/parent relationships.
    child_to_parent = {}
    for parent in nodes_by_id.values():
        for child_id in parent.get("children") or []:
            child_to_parent[str(child_id)] = str(parent["node_id"])

    roots = [
        node
        for node in nodes_by_id.values()
        if str(node["node_id"]) not in child_to_parent
    ]
    if not roots:
        roots = list(nodes_by_id.values())

    def node_sort_key(node):
        try:
            depth = int(node.get("depth", 0))
        except (TypeError, ValueError):
            depth = 0
        return (-depth, str(node.get("node_id", "")))

    def render(node_id: str, level: int, visited: set):
        if node_id in visited:
            return []
        visited.add(node_id)
        node = nodes_by_id[node_id]
        node_guidance = node.get("guidance")
        prefix = "" if level == 0 else f"{'    ' * (level - 1)}    -> "
        content = f"[{node_id}]"
        if node_guidance:
            content += f" {node_guidance}"
        lines = [f"{prefix}{content}"]

        children = [
            nodes_by_id[str(child_id)]
            for child_id in node.get("children") or []
            if str(child_id) in nodes_by_id
        ]
        children.sort(key=node_sort_key)
        for child in children:
            lines.extend(render(str(child["node_id"]), level + 1, visited))
        return lines

    visited = set()
    lines = []
    for root in sorted(roots, key=node_sort_key):
        lines.extend(render(str(root["node_id"]), 0, visited))

    # Include any nodes not reached due to missing or inconsistent children.
    for node in sorted(nodes_by_id.values(), key=node_sort_key):
        node_id = str(node["node_id"])
        if node_id not in visited:
            lines.extend(render(node_id, 0, visited))

    return "\n".join(lines).rstrip() + ("\n" if lines else "")


def retrieve_guidance(
    client,
    provider,
    model,
    vul_code: str,
    cwe_id: str,
    description: Optional[str],
    tree_json: dict,
    cache_path: str,
    cve_id: Optional[str] = None,
    top_k: int = 1,
):
    """
    Main function updated to check the CSV cache before hitting the LLM.
    """
    if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 1:
        raise ValueError("top_k must be a positive integer")
    # 1. Load or initialize the cache DataFrame
    if os.path.exists(cache_path):
        cache_df = pd.read_csv(cache_path)
    else:
        cache_df = pd.DataFrame(columns=[
            "vuln_code",
            "cwe_id",
            "vuln_code_summary",
            "most_similar_summary_id",
            "explanation",
            "top_k_matches",
            "top_k",
        ])

    # 2. Check if the exact vulnerable code snippet is already in the cache
    if "top_k" not in cache_df.columns:
        cache_df["top_k"] = 1
    cached_top_k = pd.to_numeric(cache_df["top_k"], errors="coerce").fillna(1)
    cache_hit = cache_df[
        (cache_df["vuln_code"] == vul_code) & (cached_top_k == top_k)
    ]
    matches = []

    if not cache_hit.empty:
        print("Cache hit! Retrieving LLM responses from CSV cache...")
        vuln_code_summary = cache_hit.iloc[0]['vuln_code_summary']
        most_similar_node_id = str(cache_hit.iloc[0]['most_similar_summary_id'])
        explanation = cache_hit.iloc[0]['explanation']
        if "top_k_matches" in cache_hit.columns:
            serialized_matches = cache_hit.iloc[0]["top_k_matches"]
            if isinstance(serialized_matches, str) and serialized_matches:
                try:
                    cached_matches = json.loads(serialized_matches)
                    if isinstance(cached_matches, list):
                        matches = [
                            {
                                "node_id": match["node_id"],
                                "explanation": match.get("explanation"),
                            }
                            for match in cached_matches
                            if isinstance(match, dict)
                            and isinstance(match.get("node_id"), str)
                            and match["node_id"]
                        ]
                except json.JSONDecodeError:
                    matches = []
        if top_k > 1 and not matches:
            matches = [{
                "node_id": most_similar_node_id,
                "explanation": explanation,
            }]
    else:
        print("Cache miss. Generating LLM responses...")
        detail_level = "high"
        vuln_code_summary = process_vulnerable_code(client=client, provider=provider, model=model, code=vul_code, cwe_id=cwe_id, detail_level=detail_level, description=description)
        retrieved_matches = retrieve_most_similar_summary(
            client,
            provider,
            model,
            tree_json,
            vuln_code_summary,
            cwe_id,
            description,
            top_k=top_k,
        )
        if top_k == 1:
            most_similar_node_id, explanation = retrieved_matches
            matches = [{"node_id": most_similar_node_id, "explanation": explanation}]
        else:
            most_similar_node_id, explanation, matches = retrieved_matches
        print(
            f"Retrieved {len(matches)} matching nodes for CWE {cwe_id}, "
            f"ids: {[match['node_id'] for match in matches]}"
        )
        # 3. Save the new LLM generations to the cache and write to CSV
        new_row = pd.DataFrame([{
            "vuln_code": vul_code,
            "cwe_id": cwe_id,
            "vuln_code_summary": vuln_code_summary,
            "most_similar_summary_id": most_similar_node_id,
            "explanation": explanation,
            "top_k_matches": json.dumps(matches, ensure_ascii=False),
            "top_k": top_k,
        }])
        cache_df = pd.concat([cache_df, new_row], ignore_index=True)
        cache_df.to_csv(cache_path, index=False)
        print("New responses saved to cache.")

    # 4. existing tree traversal
    if top_k > 1 and matches:
        guidance_subtree = []
        seen_node_ids = set()
        for match in matches[:top_k]:
            if not match.get("node_id") or match["node_id"] in seen_node_ids:
                continue
            seen_node_ids.add(match["node_id"])
            guidance_subtree.extend(retrieve_subtree(str(match["node_id"]), tree_json))
    else:
        guidance_subtree = retrieve_subtree(most_similar_node_id, tree_json)
    # print(guidance_subtree)
    guidance = extract_guidance(guidance_subtree)
    # print("------------------------ RETRIEVED GUIDANCE ------------------------")
    # print(guidance)
    # print("--------------------------------------------------------------------")
    log_retrieval_call(
        provider=provider,
        model=model,
        top_k=top_k,
        cwe_id=cwe_id,
        cve_id=cve_id,
        vulnerable_code=vul_code,
        description=description,
        input_tree=tree_json,
        guidance=guidance,
        vulnerability_summary=vuln_code_summary,
        matched_node_id=most_similar_node_id,
        explanation=explanation,
        nodes=guidance_subtree,
        cache_hit=not cache_hit.empty,
    )
    # print(guidance)
    # Returning all generated components so the main script can print them
    if top_k > 1:
        return (
            guidance,
            vuln_code_summary,
            most_similar_node_id,
            explanation,
            matches,
        )
    return guidance, vuln_code_summary, most_similar_node_id, explanation


def remove_first_line(text: Optional[str]) -> str:
    if not isinstance(text, str):
        return ""
    lines = text.splitlines()
    i = 0
    while i < len(lines) and lines[i].strip() == "":
        i += 1

    if i < len(lines) and lines[i].strip().startswith("---"):
        i += 1
        if i < len(lines) and lines[i].strip().startswith("+++"):
            i += 1

    return "\n".join(lines[i:])