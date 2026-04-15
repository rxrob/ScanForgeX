from __future__ import annotations

import shutil
from pathlib import Path


def resolve_configured_tool(configured_path: str, base_dir: Path) -> str | None:
    candidate = Path(configured_path).expanduser()

    if candidate.is_absolute():
        return str(candidate) if candidate.exists() else None

    relative_candidate = (base_dir / candidate).resolve()
    if relative_candidate.exists():
        return str(relative_candidate)

    if candidate.exists():
        return str(candidate.resolve())

    return shutil.which(configured_path)

