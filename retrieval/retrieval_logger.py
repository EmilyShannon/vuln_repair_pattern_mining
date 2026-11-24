"""Automatic JSON logging for guidance retrieval calls."""

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


# REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
LOG_DIRECTORY = Path("logs") / "retrieval"
TEMPLATE_LOG_PATH = "prompt_templates.json"
CALL_LOG_PATH = "retrieval_calls.jsonl"
_LOCK = threading.Lock()


def _ensure_log_directory() -> None:
    LOG_DIRECTORY.mkdir(parents=True, exist_ok=True)


def log_prompt_template(name: str, template: str) -> None:
    """Write a prompt template once, preserving it across repeated calls."""
    with _LOCK:
        _ensure_log_directory()
        templates: dict[str, str] = {}
        if TEMPLATE_LOG_PATH.exists():
            try:
                with TEMPLATE_LOG_PATH.open("r", encoding="utf-8") as template_file:
                    loaded = json.load(template_file)
                if isinstance(loaded, dict):
                    templates = loaded
            except (json.JSONDecodeError, OSError):
                templates = {}

        if templates.get(name) == template:
            return
        templates[name] = template
        temporary_path = TEMPLATE_LOG_PATH.with_suffix(".json.tmp")
        with temporary_path.open("w", encoding="utf-8") as template_file:
            json.dump(templates, template_file, indent=2, ensure_ascii=False)
        os.replace(temporary_path, TEMPLATE_LOG_PATH)


def log_retrieval_call(
    *,
    cwe_id: str,
    cve_id: str | None,
    vulnerable_code: str,
    description: str | None,
    input_tree: dict,
    guidance: str,
    vulnerability_summary: str,
    matched_summary: str | None,
    matched_node_id: str | None,
    explanation: str | None,
    nodes: list[dict],
    cache_hit: bool,
) -> None:
    """Append one structured record for a completed retrieval call."""
    record: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "input": {
            "cwe_id": cwe_id,
            "cve_id": cve_id,
            "vulnerable_code": vulnerable_code,
            "description": description,
            "tree": input_tree,
        },
        "output": {
            "nodes": nodes,
            "guidance": guidance,
            "vulnerability_summary": vulnerability_summary,
            "matched_summary": matched_summary,
            "matched_node_id": matched_node_id,
            "explanation": explanation,
        },
        "cache_hit": cache_hit,
    }
    with _LOCK:
        _ensure_log_directory()
        with CALL_LOG_PATH.open("a", encoding="utf-8") as call_log:
            call_log.write(json.dumps(record, ensure_ascii=False) + "\n")
