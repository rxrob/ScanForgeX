from __future__ import annotations

from sitewatch.config import AppConfig
from sitewatch.scanners.base import Scanner, ScannerInfo
from sitewatch.scanners.nuclei import NucleiScanner
from sitewatch.scanners.passive import PassiveScanner
from sitewatch.scanners.subprocess_runner import SafeSubprocessRunner
from sitewatch.scanners.testssl import TestsslScanner


class ScannerRegistry:
    def __init__(self, config: AppConfig, runner: SafeSubprocessRunner | None = None) -> None:
        shared_runner = runner or SafeSubprocessRunner()
        self.runner = shared_runner
        scanners: list[Scanner] = [
            PassiveScanner(config),
            NucleiScanner(config, runner=shared_runner),
            TestsslScanner(config, runner=shared_runner),
        ]
        self._scanners = {scanner.scanner_id: scanner for scanner in scanners}

    def get(self, scanner_id: str) -> Scanner | None:
        return self._scanners.get(scanner_id)

    def list_infos(self) -> list[ScannerInfo]:
        return [scanner.info() for scanner in self._scanners.values()]

