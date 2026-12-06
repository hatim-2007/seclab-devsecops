"""Shared scanner utilities and exclusion helpers."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterator

DEFAULT_EXCLUDES: tuple[str, ...] = (
    "tests",
    "dist",
    "build",
    "_vendor",
    ".venv",
    "venv",
    "node_modules",
    ".git",
    "__pycache__",
    ".pytest_cache",
    "seclab-reports",
)

TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".env",
        ".txt",
        ".md",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".sh",
        ".ps1",
        ".dockerfile",
    }
)


def is_excluded(path: Path, root: Path, excludes: tuple[str, ...] = DEFAULT_EXCLUDES) -> bool:
    """Return True if any path segment relative to root matches an excluded directory."""
    try:
        rel_parts = path.resolve().relative_to(root.resolve()).parts
    except ValueError:
        rel_parts = path.parts
    exclude_set = {e.strip("/\\") for e in excludes}
    return any(part in exclude_set for part in rel_parts)


def to_relative_posix(file_path: str | Path, root: Path) -> str:
    """Convert an absolute or relative path into a clean POSIX relative path."""
    path_obj = Path(file_path)
    try:
        rel = path_obj.resolve().relative_to(root.resolve())
        return rel.as_posix()
    except ValueError:
        return path_obj.as_posix()


def iter_scannable_files(
    root: Path,
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
    extensions: frozenset[str] | None = None,
    max_bytes: int = 1_500_000,
) -> Iterator[Path]:
    """Yield non-excluded, readable files under root."""
    exclude_set = {e.strip("/\\") for e in excludes}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in exclude_set]
        for filename in filenames:
            file_path = Path(dirpath) / filename
            if extensions is not None:
                suffix = file_path.suffix.lower()
                if suffix not in extensions and filename.lower() != "dockerfile":
                    continue
            try:
                if file_path.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            yield file_path
