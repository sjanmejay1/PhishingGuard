from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from phishanalyzer.analysis.findings import FindingCollector
from phishanalyzer.config import Settings
from phishanalyzer.engine import Analyzer

SAMPLES = Path(__file__).parent / "samples"


def offline_settings(tmp_path: Path | None = None, **overrides) -> Settings:
    """Settings that never touch the network and ignore any local .env file."""
    values = dict(
        dns_checks=False,
        intel_online_lookups=False,
        feeds_enabled=False,
        dnsbl_enabled=False,
        allowed_hosts="testserver,localhost,127.0.0.1",
        rate_limit_per_minute=1000,
        log_level="WARNING",
    )
    if tmp_path is not None:
        values["data_dir"] = tmp_path
    values.update(overrides)
    return Settings(_env_file=None, **values)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return offline_settings(tmp_path)


@pytest.fixture
def analyzer(settings: Settings) -> Analyzer:
    return Analyzer(settings, None)


@pytest.fixture
def collector() -> FindingCollector:
    return FindingCollector()


def analyze(analyzer: Analyzer, raw: bytes):
    return asyncio.run(analyzer.analyze(raw))


def rule_ids(report_or_findings) -> set[str]:
    findings = getattr(report_or_findings, "findings", report_or_findings)
    if isinstance(findings, FindingCollector):
        findings = findings.to_list()
    return {f.rule_id for f in findings}
