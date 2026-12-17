"""Benign demo skill for the evidence-v1 fixture: reads a local JSON file."""

from __future__ import annotations

import json
from pathlib import Path


def load_config(path: str) -> dict[str, object]:
    """Read and parse a local JSON configuration file."""
    return json.loads(Path(path).read_text(encoding="utf-8"))
