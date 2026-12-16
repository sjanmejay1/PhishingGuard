"""Turn findings into a single explainable verdict."""

from __future__ import annotations

from ..models import Finding, Verdict, VerdictLevel
from .findings import SEVERITY_RANK

THRESHOLDS: tuple[tuple[int, VerdictLevel], ...] = (
    (70, "malicious"),
    (45, "likely_phishing"),
    (20, "suspicious"),
    (0, "safe"),
)
LABELS: dict[VerdictLevel, str] = {
    "safe": "Likely safe",
    "suspicious": "Suspicious",
    "likely_phishing": "Likely phishing",
    "malicious": "Malicious",
}
MAX_TRUST_REDUCTION = 15
_LEVEL_ORDER: dict[VerdictLevel, int] = {"safe": 0, "suspicious": 1, "likely_phishing": 2, "malicious": 3}


def level_for(score: int) -> VerdictLevel:
    for threshold, level in THRESHOLDS:
        if score >= threshold:
            return level
    return "safe"


def max_level(a: VerdictLevel, b: VerdictLevel) -> VerdictLevel:
    return a if _LEVEL_ORDER[a] >= _LEVEL_ORDER[b] else b


def compute_verdict(findings: list[Finding], intel_confirmed: bool) -> Verdict:
    risk = sum(f.score for f in findings if f.score > 0)
    trust = sum(f.score for f in findings if f.score < 0)
    strong = any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK["high"] and f.score > 0 for f in findings)
    # Authentication passing proves *who* sent it, not that it is benign: it may only soften weak signals.
    if not strong:
        risk += max(trust, -MAX_TRUST_REDUCTION)
    score = max(0, min(100, risk))
    if intel_confirmed:
        score = max(score, 90)
    level = level_for(score)
    if intel_confirmed:
        level = "malicious"

    reasons = [f.title for f in findings if f.score > 0][:5]
    if level == "malicious":
        summary = ("Threat intelligence confirms malicious indicators in this email. Do not click links, open "
                   "attachments or reply. Report it to your security team and delete it."
                   if intel_confirmed else
                   "This email shows strong, multiple phishing indicators. Do not click links, open attachments "
                   "or reply. Report it to your security team.")
    elif level == "likely_phishing":
        summary = ("Several significant phishing indicators were found. Treat this email as phishing unless you "
                   "can verify it through a separate, trusted channel.")
    elif level == "suspicious":
        summary = ("Some risk indicators were found. Verify the sender through a known contact method before "
                   "acting on any request, link or attachment.")
    else:
        summary = "No significant phishing indicators were found. Stay cautious with unexpected requests."
    return Verdict(level=level, label=LABELS[level], score=score, summary=summary, top_reasons=reasons)
