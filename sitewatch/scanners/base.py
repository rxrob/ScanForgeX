from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from sitewatch.scanners.models import ScanResult


@dataclass(slots=True)
class ScannerInfo:
    id: str
    name: str
    description: str
    safe_by_default: bool
    available: bool
    supported_modes: list[str] | None = None
    default_mode: str = "quick"
    mode_descriptions: dict[str, str] | None = None
    max_runtime_seconds: dict[str, int] | None = None
    path_hint: str = ""
    installed_path: str = ""
    version: str = ""
    install_guides: dict[str, list[str]] | None = None
    source_links: list[dict[str, str]] | None = None
    notes: list[str] | None = None


class Scanner(ABC):
    scanner_id = ""
    display_name = ""
    description = ""
    safe_by_default = True

    @abstractmethod
    def is_available(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def run(self, asset: dict[str, Any], mode: str = "quick") -> ScanResult:
        raise NotImplementedError

    @abstractmethod
    def path_hint(self) -> str:
        raise NotImplementedError

    def supported_modes(self) -> list[str]:
        return ["quick"]

    def default_mode(self) -> str:
        modes = self.supported_modes()
        return modes[0] if modes else "quick"

    def mode_descriptions(self) -> dict[str, str]:
        return {
            "quick": "Focused default checks for fast repeatable validation.",
        }

    def max_runtime_seconds(self, mode: str = "quick") -> int:
        return 300

    def resolved_path(self) -> str:
        return ""

    def version(self) -> str:
        return ""

    def install_guides(self) -> dict[str, list[str]]:
        return {}

    def source_links(self) -> list[dict[str, str]]:
        return []

    def notes(self) -> list[str]:
        return []

    def info(self) -> ScannerInfo:
        return ScannerInfo(
            id=self.scanner_id,
            name=self.display_name,
            description=self.description,
            safe_by_default=self.safe_by_default,
            available=self.is_available(),
            supported_modes=self.supported_modes(),
            default_mode=self.default_mode(),
            mode_descriptions=self.mode_descriptions(),
            max_runtime_seconds={
                mode: self.max_runtime_seconds(mode) for mode in self.supported_modes()
            },
            path_hint=self.path_hint(),
            installed_path=self.resolved_path(),
            version=self.version(),
            install_guides=self.install_guides(),
            source_links=self.source_links(),
            notes=self.notes(),
        )
