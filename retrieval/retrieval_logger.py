"""Automatic JSON logging for guidance retrieval calls."""

import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
LOG_DIRECTORY = REPOSITORY_ROOT / "retrieval" / "logs"
TEMPLATE_LOG_PATH: Path | None = None
CALL_LOG_PATH: Path | None = None
_LOCK = threading.RLock()
_RUN_DIRECTORIES: dict[tuple[str, str], Path] = {}
_RUN_TIMESTAMP = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def safe_model_name(model: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", model.strip())


def _safe_context_component(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip())
    return safe or "unknown"


def get_run_directory(provider: str | None = None, model: str | None = None) -> Path:
    provider_name = _safe_context_component(provider or "unknown")
    model_name = safe_model_name(model or "unknown")
    context = (provider_name, model_name)
    with _LOCK:
        run_directory = _RUN_DIRECTORIES.get(context)
        if run_directory is None:
            run_directory = LOG_DIRECTORY / provider_name / model_name / _RUN_TIMESTAMP
            run_directory.mkdir(parents=True, exist_ok=True)
            _RUN_DIRECTORIES[context] = run_directory
        return run_directory


def _set_active_paths(provider: str | None, model: str | None) -> tuple[Path, Path]:
    global TEMPLATE_LOG_PATH, CALL_LOG_PATH
    run_directory = get_run_directory(provider, model)
    TEMPLATE_LOG_PATH = run_directory / "prompt_templates.json"
    CALL_LOG_PATH = run_directory / "retrieval_calls.jsonl"
    return TEMPLATE_LOG_PATH, CALL_LOG_PATH


def log_prompt_template(
    name: str,
    template: str,
    provider: str | None = None,
    model: str | None = None,
) -> None:
    """Write a prompt template once, preserving it across repeated calls."""
    with _LOCK:
        _set_active_paths(provider, model)
        template_path = TEMPLATE_LOG_PATH
        if template_path is None:
            return
        templates: dict[str, str] = {}
        if template_path.exists():
            try:
                with template_path.open("r", encoding="utf-8") as template_file:
                    loaded = json.load(template_file)
                if isinstance(loaded, dict):
                    templates = loaded
            except (json.JSONDecodeError, OSError):
                templates = {}

        if templates.get(name) == template:
            return
        templates[name] = template
        temporary_path = template_path.with_suffix(".json.tmp")
        with temporary_path.open("w", encoding="utf-8") as template_file:
            json.dump(templates, template_file, indent=2, ensure_ascii=False)
        os.replace(temporary_path, template_path)


def log_retrieval_call(
    *,
    provider: str | None = None,
    model: str | None = None,
    top_k: int,
    cwe_id: str,
    cve_id: str | None,
    vulnerable_code: str,
    description: str | None,
    input_tree: dict,
    guidance: str,
    vulnerability_summary: str,
    matched_node_id: str | None,
    explanation: str | None,
    nodes: list[dict],
    cache_hit: bool,
) -> None:
    """Append one structured record for a completed retrieval call."""
    record: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "provider": provider,
        "model": model,
        "top_k": top_k,
        "input": {
            "cwe_id": cwe_id,
            "cve_id": cve_id,
            "vulnerable_code": vulnerable_code,
            "description": description,
            "tree": input_tree,
        },
        "output": {
            "top_k": top_k,
            "nodes": nodes,
            "guidance": guidance,
            "vulnerability_summary": vulnerability_summary,
            "matched_node_id": matched_node_id,
            "explanation": explanation,
        },
        "cache_hit": cache_hit,
    }
    # print(f"Logging retrieval call for CWE {cwe_id}, CVE {cve_id}, num nodes={len(nodes)}, explanation={explanation}")
    with _LOCK:
        _, call_path = _set_active_paths(provider, model)
        with call_path.open("a", encoding="utf-8") as call_log:
            call_log.write(json.dumps(record, ensure_ascii=False) + "\n")
