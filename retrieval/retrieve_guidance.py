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

        Return exactly the {top_k} most similar nodes, ranked from best to worst.
        For each match, use these labels with a newline after each value:
        MATCH_<rank>_SUMMARY: <summary>
        MATCH_<rank>_NODE_ID: <node_id>
        MATCH_<rank>_EXPLANATION: <explanation>
        For top_k=1, you may instead use the legacy labels MOST_SIMILAR_SUMMARY, MOST_SIMILAR_NODE_ID, and EXPLANATION.

        VULNERABILITY SUMMARY:
        {vuln_code_summary}
        CWE ID: {cwe_id}
        DESCRIPTION: {description}
        JSON TREE:
        {compact_tree}
        """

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
    log_prompt_template("vulnerable_code_summary", VULNERABLE_CODE_SUMMARY_TEMPLATE)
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
    compact_tree = json.dumps(
        _retrieval_tree_representation(tree),
        ensure_ascii=False,
        separators=(",", ":"),
    )
    log_prompt_template(
        "similar_node_selection",
        SIMILAR_NODE_SELECTION_TEMPLATE,
    )
    prompt = SIMILAR_NODE_SELECTION_TEMPLATE.format(
        vuln_code_summary=vuln_code_summary,
        cwe_id=cwe_id,
        description=description,
        compact_tree=compact_tree,
        top_k=top_k,
    )
    # print("words in the prompt: " + str(len(prompt.split(" "))))
    # print("words in the tree: " + str(len(compact_tree.split(" "))))
    # print("PROMPT:\n" + prompt)
    if provider == "openai":
        response = client.responses.create(
            model=model,
            input=[{"role": "user", "content": prompt}],
        )
        output = response.output_text.strip()
    elif provider == "ollama":
        try:
            response = client.generate(model=model, prompt=prompt)
        except Exception as exc:
            return f"[ollama error: {exc}]"
        output = extract_ollama_response(response)
    else:
        raise ValueError(f"Unsupported provider: {provider}")

    # Find the id, summary and explanation in the response
    matches = []
    for line in output.splitlines():
        if line.startswith("MOST_SIMILAR_SUMMARY:"): 
            match_summary = line[len("MOST_SIMILAR_SUMMARY:"):].strip()
        elif line.startswith("MOST_SIMILAR_NODE_ID:"):
            match_node_id = line[len("MOST_SIMILAR_NODE_ID:"):].strip()
        elif line.startswith("EXPLANATION:"):
            match_explanation = line[len("EXPLANATION:"):].strip()

    if top_k == 1:
        most_similar_summary = next(
            (line[len("MOST_SIMILAR_SUMMARY:"):].strip()
             for line in output.splitlines()
             if line.startswith("MOST_SIMILAR_SUMMARY:")),
            None,
        )
        most_similar_node_id = next(
            (line[len("MOST_SIMILAR_NODE_ID:"):].strip()
             for line in output.splitlines()
             if line.startswith("MOST_SIMILAR_NODE_ID:")),
            None,
        )
        explanation = next(
            (line[len("EXPLANATION:"):].strip()
             for line in output.splitlines()
             if line.startswith("EXPLANATION:")),
            None,
        )
        return most_similar_summary, most_similar_node_id, explanation

    for rank in range(1, top_k + 1):
        summary_prefix = f"MATCH_{rank}_SUMMARY:"
        node_prefix = f"MATCH_{rank}_NODE_ID:"
        explanation_prefix = f"MATCH_{rank}_EXPLANATION:"
        matches.append({
            "summary": next(
                (line[len(summary_prefix):].strip()
                 for line in output.splitlines()
                 if line.startswith(summary_prefix)),
                None,
            ),
            "node_id": next(
                (line[len(node_prefix):].strip()
                 for line in output.splitlines()
                 if line.startswith(node_prefix)),
                None,
            ),
            "explanation": next(
                (line[len(explanation_prefix):].strip()
                 for line in output.splitlines()
                 if line.startswith(explanation_prefix)),
                None,
            ),
        })
    matches = [match for match in matches if match["node_id"] is not None]
    first = matches[0] if matches else {"summary": None, "node_id": None, "explanation": None}
    return (
        first["summary"],
        first["node_id"],
        first["explanation"],
        matches,
    )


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
    # print("Extracting guidance from subtree:")
    # print(subtree)
    guidance = ""
    for node in subtree:
        guidance += f"Depth {node['depth']}: {node['guidance']}\n"
    return guidance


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
            "most_similar_summary",
            "most_similar_summary_id",
            "explanation",
            "top_k_matches",
        ])

    # 2. Check if the exact vulnerable code snippet is already in the cache
    cache_hit = cache_df[cache_df['vuln_code'] == vul_code]
    matches = []

    if not cache_hit.empty:
        print("Cache hit! Retrieving LLM responses from CSV cache...")
        vuln_code_summary = cache_hit.iloc[0]['vuln_code_summary']
        most_similar_summary = cache_hit.iloc[0]['most_similar_summary']
        most_similar_summary_id = str(cache_hit.iloc[0]['most_similar_summary_id'])
        explanation = cache_hit.iloc[0]['explanation']
        if "top_k_matches" in cache_hit.columns:
            serialized_matches = cache_hit.iloc[0]["top_k_matches"]
            if isinstance(serialized_matches, str) and serialized_matches:
                try:
                    cached_matches = json.loads(serialized_matches)
                    if isinstance(cached_matches, list):
                        matches = cached_matches
                except json.JSONDecodeError:
                    matches = []
        if top_k > 1 and not matches:
            matches = [{
                "summary": most_similar_summary,
                "node_id": most_similar_summary_id,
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
            most_similar_summary, most_similar_node_id, explanation = retrieved_matches
            matches = [{
                "summary": most_similar_summary,
                "node_id": most_similar_node_id,
                "explanation": explanation,
            }]
        else:
            most_similar_summary, most_similar_node_id, explanation, matches = retrieved_matches
        most_similar_summary_id = most_similar_node_id
        
        # 3. Save the new LLM generations to the cache and write to CSV
        new_row = pd.DataFrame([{
            "vuln_code": vul_code,
            "cwe_id": cwe_id,
            "vuln_code_summary": vuln_code_summary,
            "most_similar_summary": most_similar_summary,
            "most_similar_summary_id": most_similar_summary_id,
            "explanation": explanation,
            "top_k_matches": json.dumps(matches, ensure_ascii=False),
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
        guidance_subtree = retrieve_subtree(most_similar_summary_id, tree_json)
    # print(guidance_subtree)
    guidance = extract_guidance(guidance_subtree)
    log_retrieval_call(
        cwe_id=cwe_id,
        cve_id=cve_id,
        vulnerable_code=vul_code,
        description=description,
        input_tree=tree_json,
        guidance=guidance,
        vulnerability_summary=vuln_code_summary,
        matched_summary=most_similar_summary,
        matched_node_id=most_similar_summary_id,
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
            most_similar_summary,
            most_similar_summary_id,
            explanation,
            matches,
        )
    return guidance, vuln_code_summary, most_similar_summary, most_similar_summary_id, explanation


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