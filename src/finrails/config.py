"""Reads the YAML config files, refusing repeated keys.

Plain YAML lets the second of two identical keys silently win, which could widen a role unnoticed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


class _UniqueKeyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        keys = [key.value for key, _ in node.value]
        duplicates = [key for key in keys if keys.count(key) > 1]
        if duplicates:
            raise ValueError(f"duplicate key in config: {duplicates[0]}")
        return super().construct_mapping(node, deep)


def load_yaml(path: Path) -> Any:
    """Return the file's content.

    Raises:
        ValueError: A key appears twice.
    """
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
