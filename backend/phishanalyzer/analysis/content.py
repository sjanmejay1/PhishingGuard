"""Body content analysis: social-engineering language and HTML evasion tricks."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from ..models import BodyInfo
from .brands import brand_owns_domain, brands_mentioned
from .domains import is_freemail
from .findings import FindingCollector
from .html_utils import HtmlReport

MAX_SCAN_CHARS = 200_000
PREVIEW_CHARS = 20_000
_ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f\u180e]")


@dataclass(frozen=True)
class PhraseRule:
    rule_id: str
    severity: str
    score: int
    title: str
    description: str
    patterns: tuple[str, ...]


def _rule(rule_id: str, severity: str, score: int, title: str, description: str, patterns: list[str]) -> PhraseRule:
    return PhraseRule(rule_id, severity, score, title, description, tuple(patterns))


PHRASE_RULES: tuple[PhraseRule, ...] = (
    _rule("CNT_CREDENTIAL_REQUEST", "high", 20, "Asks you to log in or verify credentials",
          "The message pushes you to sign in, verify or update account details — the core of credential phishing.",
          [r"verify your (?:account|identity|email|e-mail|information|details|mailbox)",
           r"confirm your (?:account|password|identity|details|information|email)",
           r"update your (?:payment|billing|account|banking|card) (?:information|details|method|info)",
           r"(?:log ?in|sign ?in|login) (?:to|into) (?:your account|verify|confirm|continue|restore|avoid|unlock|review)",
           r"reset your password", r"password (?:will )?expir(?:e|es|ed|ing)", r"re-?activate your account",
           r"validate your (?:account|mailbox|email)", r"mailbox (?:is )?(?:full|almost full|quota|storage)",
           r"unlock your account", r"enter your (?:password|credentials|pin|ssn|card details|login)",
           r"keep (?:your )?(?:same|current) password", r"(?:restore|regain) (?:access|your account)",
           r"verify (?:it'?s|that it is) you", r"confirm (?:your )?ownership", r"pending (?:incoming )?messages",
           r"messages? (?:were|have been) (?:held|blocked|quarantined)", r"shared (?:a )?(?:document|file) with you"]),
    _rule("CNT_URGENCY", "medium", 10, "Creates urgency or pressure",
          "Phishing relies on pressure so you act before thinking.",
          [r"\burgent(?:ly)?\b", r"\bimmediately\b", r"within (?:24|48|72|12|2|1) ?(?:hours|hrs|h)\b",
           r"as soon as possible", r"action required", r"immediate action", r"final (?:notice|warning|reminder)",
           r"last (?:warning|chance|notice)", r"expires? (?:today|soon|in \d+)", r"limited time",
           r"\bact now\b", r"respond (?:now|immediately|today)", r"failure to (?:comply|respond|verify|update)",
           r"will be (?:suspended|closed|terminated|deleted|deactivated|locked|disabled|blocked|restricted)",
           r"before it(?:'s| is) too late", r"time[- ]sensitive"]),
    _rule("CNT_THREAT", "medium", 10, "Account threat / alarm language",
          "Claims of suspicious activity or account problems are used to scare recipients.",
          [r"unusual (?:sign-?in |login )?activity", r"suspicious (?:activity|login|sign-?in|transaction)",
           r"unauthori[sz]ed (?:access|login|sign-?in|transaction|charge|purchase)",
           r"your account (?:has been|was|is|will be) (?:suspended|locked|limited|restricted|compromised|disabled|on hold)",
           r"security (?:alert|breach|warning)", r"we (?:have )?detected", r"legal action", r"\barrest warrant\b",
           r"(?:account|service) (?:suspension|termination)", r"(?:hacked|compromised) your (?:device|computer|account)"]),
    _rule("CNT_FINANCIAL", "medium", 15, "Payment, invoice or banking request",
          "Requests involving money, invoices or banking changes are typical of invoice fraud and BEC.",
          [r"wire transfer", r"bank (?:details|account|information) (?:has |have )?(?:changed|updated)",
           r"(?:change|update)(?:d)? (?:of |to )?(?:our |the )?bank(?:ing)? (?:details|account|information)",
           r"gift ?cards?", r"(?:itunes|google play|steam|amazon) (?:gift )?cards?", r"\bbitcoin\b", r"\bbtc\b",
           r"crypto(?:currency)? (?:wallet|payment|address)", r"payment (?:is )?(?:overdue|pending|failed|declined)",
           r"outstanding (?:invoice|balance|payment)", r"unpaid invoice", r"tax refund", r"\bremittance\b",
           r"invoice (?:is )?attached", r"(?:process|make) (?:a |the )?payment", r"\bach (?:transfer|payment)\b",
           r"routing number", r"swift code"]),
    _rule("CNT_REWARD", "medium", 10, "Prize, reward or refund bait",
          "Unexpected prizes and refunds are classic lures.",
          [r"you(?:'ve| have)? won", r"\bcongratulations\b", r"claim your (?:prize|reward|gift|refund|bonus|winnings)",
           r"selected (?:to receive|as (?:a|the) winner)", r"\blottery\b", r"free gift", r"cash prize",
           r"\binheritance\b", r"\bbeneficiary\b", r"(?:million|thousand) (?:dollars|usd|euros|pounds)",
           r"compensation (?:fund|payment)", r"you are entitled to"]),
    _rule("CNT_GENERIC_GREETING", "low", 5, "Generic greeting",
          "Impersonal greetings suggest a mass mailing rather than a real relationship.",
          [r"dear (?:customer|user|client|member|valued customer|account holder|sir/madam|sir or madam|"
           r"beneficiary|email user|e-mail user|webmail user|recipient|subscriber|friend)",
           r"hello (?:user|customer|dear)", r"dear [\w.+-]+@[\w.-]+"]),
    _rule("CNT_BEC_SECRECY", "medium", 10, "Secrecy / unusual-request language",
          "Requests for discretion or quick favours are typical of CEO-fraud (BEC) emails.",
          [r"are you (?:available|at your desk|around)", r"i need (?:you to|a favou?r)", r"quick favou?r",
           r"(?:keep|treat) (?:this|it) (?:confidential|between us|private)", r"do not (?:tell|share|discuss) (?:this|with)",
           r"i(?:'m| am) (?:in a meeting|tied up|travell?ing|unavailable)", r"(?:text|send) me your (?:cell|mobile|phone|whatsapp)"]),
    _rule("CNT_ENABLE_CONTENT", "high", 25, "Asks you to enable macros/content",
          "Instructions to enable editing or macros are how malicious Office documents get to run.",
          [r"enable (?:editing|content|macros?)", r"click (?:on )?enable", r"(?:document|file) is protected"]),
    _rule("CNT_ARCHIVE_PASSWORD", "medium", 15, "Provides a password for an attachment",
          "Supplying an archive/document password lets the attacker bypass attachment scanning.",
          [r"(?:archive|zip|file|document|attachment|pdf) password\s*(?:is|:)", r"password (?:to open|for the (?:file|attachment|archive))",
           r"(?:pass|pwd|password)\s*[:=]\s*\S{3,20}"]),
    _rule("CNT_QR_LURE", "medium", 15, "QR-code lure",
          "QR codes move the phishing link off the protected computer onto a phone ('quishing').",
          [r"scan (?:the|this|below|attached)? ?qr", r"qr code"]),
    _rule("CNT_CALLBACK_SCAM", "medium", 15, "Call-back (TOAD) scam language",
          "Fake invoices that urge you to phone a number to cancel a charge lead to remote-access scams.",
          [r"call (?:us |our (?:billing|support|helpline) (?:team|department) )?(?:at|on)? ?\+?1?[\s(.-]*8\d\d[\s).-]*\d{3}[\s.-]*\d{4}",
           r"(?:to )?cancel (?:the|this|your) (?:order|subscription|renewal|charge|transaction),? (?:please )?(?:call|contact)",
           r"if you did not (?:authori[sz]e|make|request) (?:this|the) (?:purchase|transaction|charge|order),? (?:please )?call"]),
)


def _compile(rule: PhraseRule) -> re.Pattern[str]:
    return re.compile("|".join(f"(?:{p})" for p in rule.patterns), re.IGNORECASE)


_COMPILED = [(rule, _compile(rule)) for rule in PHRASE_RULES]


def normalize_for_scan(text: str) -> str:
    text = _ZERO_WIDTH.sub("", text[:MAX_SCAN_CHARS])
    text = unicodedata.normalize("NFKC", text)
    return " ".join(text.split())


def analyze_content(
    subject: str,
    text_body: str,
    html: HtmlReport | None,
    from_domain: str,
    has_image_attachment: bool,
    findings: FindingCollector,
    has_attachments: bool = False,
) -> BodyInfo:
    visible_html_text = html.text if html else ""
    display_text = text_body.strip() or visible_html_text
    corpus = normalize_for_scan(f"{subject}\n{text_body}\n{visible_html_text}")

    matched_rules: set[str] = set()
    for rule, pattern in _COMPILED:
        hits = []
        for match in pattern.finditer(corpus):
            phrase = match.group(0).strip()
            if phrase.lower() not in (h.lower() for h in hits):
                hits.append(phrase)
            if len(hits) >= 5:
                break
        if hits:
            if rule.rule_id == "CNT_QR_LURE" and not (has_image_attachment or (html and html.image_count)):
                continue
            if rule.rule_id == "CNT_ARCHIVE_PASSWORD" and not has_attachments:
                continue
            matched_rules.add(rule.rule_id)
            findings.add(rule.rule_id, "content", rule.severity, rule.score, rule.title, rule.description,  # type: ignore[arg-type]
                         [f'"{h}"' for h in hits])

    # Brand lure: credential/threat language + brand named in text, but sender is not that brand.
    if matched_rules & {"CNT_CREDENTIAL_REQUEST", "CNT_THREAT"}:
        owner = brand_owns_domain(from_domain) if from_domain else None
        for brand in brands_mentioned(f"{subject} {display_text[:20_000]}", min_keyword_len=5):
            if owner is None or owner.name != brand.name or is_freemail(from_domain):
                findings.add("CNT_BRAND_LURE", "content", "high", 20, f"Uses the {brand.name} brand as a lure",
                             f"The message talks about a {brand.name} account problem, but it was not sent by "
                             f"{brand.name} ('{from_domain or 'unknown sender'}').", brand.name)
                break

    zero_width = len(_ZERO_WIDTH.findall(text_body[:MAX_SCAN_CHARS])) + len(_ZERO_WIDTH.findall(visible_html_text[:MAX_SCAN_CHARS]))
    if zero_width > 10:
        findings.add("CNT_ZERO_WIDTH", "content", "low", 8, "Invisible characters inserted in text",
                     "Zero-width characters break up keywords so spam filters miss them.", f"{zero_width} invisible characters")

    body = BodyInfo(
        text_preview=display_text[:PREVIEW_CHARS],
        text_length=len(display_text),
        has_text=bool(text_body.strip()),
    )
    if html:
        body.has_html = True
        body.html_length = len(html.text)
        body.link_count = len(html.links)
        body.image_count = html.image_count
        body.form_count = html.form_count
        body.script_count = html.script_count
        body.hidden_text_chars = len(html.hidden_text)
        _html_findings(html, findings)
    return body


_EXEC_TITLE_RE = re.compile(
    r"(?<![a-z])(?:ceo|cfo|coo|cto|president|chairman|chairwoman|chair|director|vp|vice president|"
    r"managing director|founder|owner|partner|head of|finance|payroll|accounts? payable|treasurer|hr)(?![a-z])",
    re.IGNORECASE,
)


def analyze_bec_pattern(display_name: str, from_domain: str, findings: FindingCollector) -> None:
    """Business-email-compromise combination: personal webmail + executive title / money request."""
    if not from_domain or not is_freemail(from_domain):
        return
    title = _EXEC_TITLE_RE.search(display_name or "")
    if title:
        findings.add("HDR_EXEC_TITLE_FREEMAIL", "header", "medium", 10, "Executive / finance title on a webmail account",
                     "The sender presents themselves with a business role but writes from a personal webmail "
                     "address — a hallmark of CEO-fraud and payroll-diversion scams.", f'"{display_name}"')
    if findings.has("CNT_FINANCIAL") or findings.has("CNT_BEC_SECRECY"):
        findings.add("CNT_BEC_FREEMAIL", "content", "high", 15, "Payment or secrecy request from a webmail account",
                     "A request involving money, bank details or discretion sent from a free webmail address. "
                     "Verify by phone using a number you already know before acting.", from_domain)


def _html_findings(html: HtmlReport, findings: FindingCollector) -> None:
    if html.password_inputs:
        findings.add("CNT_HTML_PASSWORD_FORM", "content", "critical", 40, "Email contains a password form",
                     "The email body itself contains a password input field. Legitimate services never ask for "
                     "your password inside an email.", f"{html.password_inputs} password field(s)")
    elif html.form_count:
        findings.add("CNT_HTML_FORM", "content", "high", 20, "Email contains a web form",
                     "The email body contains a form that submits data to a remote server.", f"{html.form_count} form(s)")
    if html.script_count:
        findings.add("CNT_HTML_SCRIPT", "content", "high", 20, "Email contains JavaScript",
                     "Mail clients block scripts, so legitimate emails never include them; scripts here indicate "
                     "an attack or a phishing kit.", f"{html.script_count} script element(s)")
    if html.meta_refresh:
        findings.add("CNT_META_REFRESH", "content", "high", 20, "Automatic redirect (meta refresh)",
                     "The HTML tries to redirect the reader automatically.", html.meta_refresh[:3])
    if html.iframe_count:
        findings.add("CNT_IFRAME", "content", "medium", 15, "Embedded frame (iframe)",
                     "The email embeds another web page.", f"{html.iframe_count} iframe(s)")
    if len(html.hidden_text) > 80:
        findings.add("CNT_HIDDEN_TEXT", "content", "low", 8, "Hidden text",
                     "The HTML contains text hidden from the reader — used to poison spam filters "
                     "('hidden text salting').", html.hidden_text[:200])
    if html.tracking_pixels:
        findings.add("CNT_TRACKING_PIXEL", "content", "info", 0, "Tracking pixel",
                     "A 1×1 image reports when the email is opened. Common in marketing as well.",
                     f"{html.tracking_pixels} pixel(s)")
    if len(html.text) < 60 and html.image_count >= 1 and html.links:
        findings.add("CNT_IMAGE_ONLY", "content", "medium", 10, "Image-only message",
                     "The message is essentially an image with a link, which hides its text from filters.")
    if html.event_handlers:
        findings.add("CNT_EVENT_HANDLERS", "content", "medium", 10, "Inline event handlers",
                     "HTML elements carry on*-event handlers (script code).", f"{html.event_handlers} element(s)")
