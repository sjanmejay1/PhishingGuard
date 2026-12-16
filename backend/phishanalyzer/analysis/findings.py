"""De-duplicating collector for findings: each rule fires once and accumulates evidence."""

from __future__ import annotations

from collections.abc import Iterable

from ..models import Category, Finding, Severity

SEVERITY_RANK: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
MAX_EVIDENCE = 25


class FindingCollector:
    def __init__(self) -> None:
        self._findings: dict[str, Finding] = {}

    def add(
        self,
        rule_id: str,
        category: Category,
        severity: Severity,
        score: int,
        title: str,
        description: str,
        evidence: Iterable[str] | str | None = None,
    ) -> None:
        if evidence is None:
            items: list[str] = []
        elif isinstance(evidence, str):
            items = [evidence]
        else:
            items = list(evidence)
        items = [e[:500] for e in items if e]

        existing = self._findings.get(rule_id)
        if existing is None:
            self._findings[rule_id] = Finding(
                rule_id=rule_id,
                category=category,
                severity=severity,
                score=score,
                title=title,
                description=description,
                evidence=_dedupe(items)[:MAX_EVIDENCE],
            )
            return
        if SEVERITY_RANK[severity] > SEVERITY_RANK[existing.severity] or abs(score) > abs(existing.score):
            existing.severity = severity
            existing.score = score
            existing.title = title
            existing.description = description
        for item in items:
            if item not in existing.evidence and len(existing.evidence) < MAX_EVIDENCE:
                existing.evidence.append(item)

    def extend(self, findings: Iterable[Finding]) -> None:
        for f in findings:
            self.add(f.rule_id, f.category, f.severity, f.score, f.title, f.description, f.evidence)

    def has(self, rule_id: str) -> bool:
        return rule_id in self._findings

    def to_list(self) -> list[Finding]:
        return sorted(
            self._findings.values(),
            key=lambda f: (-SEVERITY_RANK[f.severity], -f.score, f.rule_id),
        )


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out
