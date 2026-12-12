"""Shared filesystem-safe names for experiment directories."""

import re


def safe_model_name(model: str) -> str:
    """Convert a provider model name into one stable directory component."""
    if not isinstance(model, str):
        raise TypeError("model must be a string")
    if not model.strip():
        raise ValueError("model must not be empty")
    return re.sub(r"[^A-Za-z0-9._-]+", "_", model.strip())
