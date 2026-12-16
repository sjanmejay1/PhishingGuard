"""Static attachment analysis.

Safety rules followed here:
* Nothing is written to disk or executed.
* Archives are *listed* from their central directory; only tiny, known XML parts of Office
  files are decompressed, and always through a hard output cap.
* PDF streams are inflated with ``zlib.decompressobj(...).decompress(data, max_length)``,
  so decompression bombs cannot exhaust memory.
"""

from __future__ import annotations

import hashlib
import io
import math
import re
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field

from ..models import ArchiveEntry, AttachmentInfo
from .brands import (
    ARCHIVE_EXTENSIONS,
    DANGEROUS_EXTENSIONS,
    DOCUMENT_LIKE_EXTENSIONS,
    HTML_EXTENSIONS,
    MACRO_EXTENSIONS,
)
from .findings import FindingCollector
from .html_utils import analyze_html
from .parser import ParsedAttachment, decode_bytes
from .urls import UrlCandidate, extract_text_urls, resolve_href

MAX_ARCHIVE_ENTRIES = 500
MAX_PDF_STREAMS = 200
MAX_PDF_INFLATE_TOTAL = 20 * 1024 * 1024
MAX_PDF_INFLATE_STREAM = 2 * 1024 * 1024
MAX_ZIP_MEMBER_READ = 1024 * 1024
_BIDI_CONTROLS = re.compile("[\u202a-\u202e\u2066-\u2069\u200e\u200f]")
_SMUGGLING_RE = re.compile(
    r"atob\s*\(|unescape\s*\(|String\.fromCharCode|eval\s*\(|new\s+Blob\s*\(|msSaveOrOpenBlob|"
    r"URL\.createObjectURL|document\.write\s*\(|window\.location|location\.replace|location\.href\s*=|"
    r"\.download\s*=|decodeURIComponent\s*\(\s*escape|crypto\.subtle|fetch\s*\(|XMLHttpRequest|\$\.ajax|"
    r"api\.telegram\.org|discord(?:app)?\.com/api/webhooks",
    re.IGNORECASE,
)
_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/=]+")
_PDF_NAME_RE = re.compile(rb"/(?:[A-Za-z0-9]|#[0-9A-Fa-f]{2}){2,40}")
_PDF_URI_RE = re.compile(rb"/URI\s*\(([^)]{1,2048})\)")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n")


@dataclass
class AttachmentResult:
    info: AttachmentInfo
    urls: list[UrlCandidate] = field(default_factory=list)


# ------------------------------------------------------------------------ helpers
def shannon_entropy(data: bytes) -> float:
    sample = data[: 2 * 1024 * 1024]
    if not sample:
        return 0.0
    counts = Counter(sample)
    total = len(sample)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def extensions(filename: str) -> list[str]:
    name = _BIDI_CONTROLS.sub("", filename).strip().lower().rstrip(". ")
    parts = name.split(".")
    return [p.strip() for p in parts[1:] if p.strip()] if len(parts) > 1 else []


def sniff_type(data: bytes) -> str:
    head = data[:4096]
    if head.startswith(b"MZ"):
        return "pe-executable"
    if head.startswith(b"\x7fELF"):
        return "elf-executable"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macho-executable"
    if head.startswith(b"%PDF-") or b"%PDF-" in head[:1024]:
        return "pdf"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole-compound"  # legacy Office (doc/xls/ppt), msg, msi
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return _zip_subtype(data)
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"MSCF"):
        return "cab"
    if head.startswith(b"ITSF"):
        return "chm"
    if head.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return "windows-shortcut"
    if head.startswith(b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3"):
        return "onenote"
    if head.startswith(b"conectix") or head.startswith(b"vhdxfile"):
        return "virtual-disk"
    for offset in (0x8001, 0x8801, 0x9001):
        if data[offset: offset + 5] == b"CD001":
            return "iso-image"
    if head.startswith(b"{\\rt"):
        return "rtf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    if head.startswith(b"BM") and len(data) > 26:
        return "bmp"
    text = head.lstrip(b"\xef\xbb\xbf\xff\xfe\xfe\xff \t\r\n").lower()
    if text.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<script", b"<meta", b"<iframe", b"<form")):
        return "html"
    if b"<svg" in text[:1024]:
        return "svg"
    if text.startswith(b"<?xml"):
        return "svg" if b"<svg" in head.lower() else "xml"
    if text.startswith(b"begin:vcalendar"):
        return "calendar"
    if head.startswith(b"#!"):
        return "script"
    if head and sum(32 <= b < 127 or b in (9, 10, 13) for b in head) / len(head) > 0.95:
        if b"<script" in data[:200_000].lower() or b"<form" in data[:200_000].lower():
            return "html"
        return "text"
    return "unknown"


def _zip_subtype(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = {n.lower() for n in zf.namelist()[:2000]}
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError):
        return "zip"
    if "[content_types].xml" in names:
        if any(n.startswith("word/") for n in names):
            return "ooxml-word"
        if any(n.startswith("xl/") for n in names):
            return "ooxml-excel"
        if any(n.startswith("ppt/") for n in names):
            return "ooxml-powerpoint"
        return "ooxml"
    if "meta-inf/manifest.mf" in names:
        return "java-archive"
    if "androidmanifest.xml" in names:
        return "android-package"
    if "mimetype" in names and any(n.startswith("content.xml") for n in names):
        return "opendocument"
    return "zip"


_EXPECTED_TYPES = {
    "pdf": {"pdf"}, "doc": {"ole-compound", "rtf"}, "xls": {"ole-compound"}, "ppt": {"ole-compound"},
    "docx": {"ooxml-word", "ooxml"}, "xlsx": {"ooxml-excel", "ooxml"}, "pptx": {"ooxml-powerpoint", "ooxml"},
    "docm": {"ooxml-word", "ooxml"}, "xlsm": {"ooxml-excel", "ooxml"}, "pptm": {"ooxml-powerpoint", "ooxml"},
    "jpg": {"jpeg"}, "jpeg": {"jpeg"}, "png": {"png"}, "gif": {"gif"}, "webp": {"webp"}, "bmp": {"bmp"},
    "zip": {"zip", "ooxml", "ooxml-word", "ooxml-excel", "ooxml-powerpoint", "java-archive", "opendocument"},
    "rar": {"rar"}, "7z": {"7z"}, "gz": {"gzip"}, "txt": {"text", "unknown"}, "csv": {"text", "unknown"},
    "rtf": {"rtf"}, "html": {"html", "text"}, "htm": {"html", "text"}, "svg": {"svg", "xml"},
    "iso": {"iso-image", "unknown"}, "exe": {"pe-executable"}, "msi": {"ole-compound"},
}
_EXECUTABLE_TYPES = {"pe-executable", "elf-executable", "macho-executable", "windows-shortcut", "chm",
                     "java-archive", "android-package", "iso-image", "virtual-disk", "onenote", "script"}


def _ole_has_macros(data: bytes) -> bool:
    sample = data[: 20 * 1024 * 1024]
    return ("_VBA_PROJECT".encode("utf-16-le") in sample or b"Attribute VB_Name" in sample
            or ("Macros".encode("utf-16-le") in sample and "VBA".encode("utf-16-le") in sample))


# ------------------------------------------------------------------------ main
def analyze_attachment(att: ParsedAttachment, findings: FindingCollector) -> AttachmentResult:
    data = att.payload
    exts = extensions(att.filename)
    ext = exts[-1] if exts else ""
    detected = "email-message" if att.content_type == "message/rfc822" else sniff_type(data)
    info = AttachmentInfo(
        filename=att.filename,
        content_type=att.content_type,
        detected_type=detected,
        extension=ext,
        size=len(data),
        md5=hashlib.md5(data, usedforsecurity=False).hexdigest(),
        sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        entropy=shannon_entropy(data),
        is_inline=att.is_inline,
    )
    result = AttachmentResult(info=info)
    label = att.filename
    scores: list[int] = []

    def flag(rule_id: str, severity: str, score: int, title: str, description: str, evidence: str | None = None) -> None:
        info.flags.append(title)
        scores.append(score)
        findings.add(rule_id, "attachment", severity, score, title, description, evidence or label)  # type: ignore[arg-type]

    if att.content_type == "message/rfc822":
        flag("ATT_EMBEDDED_EMAIL", "info", 0, "Embedded email message",
             "An email is attached to this email (e.g. a forwarded report). It is analyzed separately below.")
        info.risk = 0
        return result

    if _BIDI_CONTROLS.search(att.filename):
        flag("ATT_RTLO_FILENAME", "critical", 40, "Right-to-left override in file name",
             "The file name contains invisible Unicode direction controls that reverse how it is displayed "
             "(e.g. 'invoice\u202egpj.exe' shows as 'invoiceexe.jpg').", repr(att.filename))
    if len(exts) >= 2 and exts[-1] in DANGEROUS_EXTENSIONS | HTML_EXTENSIONS and exts[-2] in DOCUMENT_LIKE_EXTENSIONS:
        flag("ATT_DOUBLE_EXTENSION", "high", 30, "Double file extension",
             f"'{att.filename}' disguises a .{exts[-1]} file as a .{exts[-2]} document.")
    if re.search(r"\s{5,}\.\w+$", att.filename):
        flag("ATT_PADDED_EXTENSION", "medium", 15, "Extension hidden by padding",
             "Long whitespace before the extension pushes it out of view.")

    if ext in DANGEROUS_EXTENSIONS:
        flag("ATT_DANGEROUS_TYPE", "high", 35, f"Dangerous file type (.{ext})",
             f".{ext} files can execute code when opened and are almost never sent legitimately by email.")
    elif detected in _EXECUTABLE_TYPES and detected != "script":
        flag("ATT_DANGEROUS_TYPE", "high", 35, f"Executable content ({detected})",
             "The file content is executable/disk-image data regardless of its name.")
    if ext in HTML_EXTENSIONS or detected in ("html", "svg"):
        flag("ATT_HTML_FILE", "medium", 15, "HTML/SVG attachment",
             "HTML and SVG attachments open in the browser and are widely used for local phishing pages and "
             "HTML smuggling.")
    if ext in MACRO_EXTENSIONS:
        flag("ATT_MACRO_ENABLED", "high", 30, "Macro-enabled Office file",
             f".{ext} documents can contain VBA macros that run code when 'Enable Content' is clicked.")

    expected = _EXPECTED_TYPES.get(ext)
    if expected and detected not in expected and detected != "unknown":
        severity, score = ("critical", 40) if detected in _EXECUTABLE_TYPES else ("high", 20)
        flag("ATT_TYPE_MISMATCH", severity, score, "File extension does not match content",
             f"'{att.filename}' is named .{ext} but its content is {detected}.")
    declared = att.content_type
    if declared in ("application/pdf", "image/jpeg", "image/png", "text/plain") and detected in _EXECUTABLE_TYPES:
        flag("ATT_TYPE_MISMATCH", "critical", 40, "Declared MIME type hides executable",
             f"Declared as {declared} but the content is {detected}.")

    # ---- deep inspection by detected type
    if detected in ("zip", "ooxml", "ooxml-word", "ooxml-excel", "ooxml-powerpoint", "java-archive", "opendocument"):
        _inspect_zip(att, info, flag)
    elif detected in ("rar", "7z", "gzip", "bzip2", "xz", "cab") or ext in ARCHIVE_EXTENSIONS:
        flag("ATT_ARCHIVE_UNINSPECTED", "low", 5, f"Archive ({detected})",
             "Archives hide their contents from many scanners; this format is listed but not inspected.")
    if detected == "ole-compound" and _ole_has_macros(data):
        flag("ATT_MACRO_PRESENT", "high", 30, "Office document contains VBA macros",
             "A VBA project was found inside the document.")
    if detected == "pdf":
        result.urls.extend(_inspect_pdf(att, flag))
    if detected in ("html", "svg") or ext in HTML_EXTENSIONS:
        result.urls.extend(_inspect_html(att, flag))
    if detected == "rtf":
        sample = data[:5 * 1024 * 1024].lower()
        if b"\\objdata" in sample or b"\\objupdate" in sample or b"equation.3" in sample:
            flag("ATT_RTF_OBJECT", "high", 25, "RTF with embedded OLE object",
                 "Embedded objects in RTF files are used by exploits (e.g. Equation Editor CVE-2017-11882).")
    if detected == "text" and ext in ("txt", "csv", ""):
        result.urls.extend(extract_text_urls(decode_bytes(data[:1_000_000], None), f"attachment:{label}"))
    if att.content_type == "text/calendar" or detected == "calendar":
        result.urls.extend(extract_text_urls(decode_bytes(data[:1_000_000], None), f"attachment:{label}"))
    if len(data) == 0:
        info.flags.append("Empty file")

    info.risk = min(100, sum(scores))
    return result


def _inspect_zip(att: ParsedAttachment, info: AttachmentInfo, flag) -> None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(att.payload))
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError):
        flag("ATT_CORRUPT_ARCHIVE", "low", 5, "Corrupt or malformed archive",
             "The archive could not be read — malformed archives are used to evade scanners.")
        return
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            info.flags.append(f"Archive has {len(infos)} entries; first {MAX_ARCHIVE_ENTRIES} listed")
        total_uncompressed = 0
        encrypted_any = False
        names_lower = []
        for zi in infos[:MAX_ARCHIVE_ENTRIES]:
            name = zi.filename[:300]
            names_lower.append(name.lower())
            encrypted = bool(zi.flag_bits & 0x1)
            encrypted_any |= encrypted
            total_uncompressed += max(0, zi.file_size)
            entry = ArchiveEntry(name=name, size=zi.file_size, compressed_size=zi.compress_size, encrypted=encrypted)
            inner_exts = extensions(name.rsplit("/", 1)[-1])
            inner_ext = inner_exts[-1] if inner_exts else ""
            is_office_part = info.detected_type.startswith("ooxml") or info.detected_type == "opendocument"
            if not is_office_part:
                if inner_ext in DANGEROUS_EXTENSIONS:
                    entry.flags.append("dangerous type")
                    flag("ATT_ARCHIVE_DANGEROUS_CONTENT", "high", 35, "Archive contains executable/script files",
                         f"The archive contains '{name}', a file type that can run code.", f"{att.filename} → {name}")
                elif inner_ext in HTML_EXTENSIONS:
                    entry.flags.append("html")
                    flag("ATT_ARCHIVE_HTML", "medium", 15, "Archive contains HTML/SVG files",
                         "HTML files inside archives are a common way to deliver local phishing pages.",
                         f"{att.filename} → {name}")
                elif inner_ext in ARCHIVE_EXTENSIONS:
                    entry.flags.append("nested archive")
                    flag("ATT_NESTED_ARCHIVE", "low", 8, "Nested archive",
                         "Archives inside archives are used to evade scanning.", f"{att.filename} → {name}")
                if len(inner_exts) >= 2 and inner_exts[-1] in DANGEROUS_EXTENSIONS and inner_exts[-2] in DOCUMENT_LIKE_EXTENSIONS:
                    entry.flags.append("double extension")
                    flag("ATT_DOUBLE_EXTENSION", "high", 30, "Double file extension",
                         f"'{name}' disguises an executable as a document.", f"{att.filename} → {name}")
                if _BIDI_CONTROLS.search(name):
                    entry.flags.append("RTL override")
                    flag("ATT_RTLO_FILENAME", "critical", 40, "Right-to-left override in file name",
                         "A file name inside the archive uses Unicode direction tricks.", f"{att.filename} → {name!r}")
            info.archive_entries.append(entry)

        if encrypted_any:
            flag("ATT_ENCRYPTED_ARCHIVE", "high", 25, "Password-protected archive",
                 "Encrypted archives cannot be scanned by security gateways — a common malware delivery trick, "
                 "usually with the password written in the email body.")
        compressed = max(1, len(att.payload))
        if total_uncompressed > 1024 ** 3 or (total_uncompressed > 50 * 1024 ** 2 and total_uncompressed / compressed > 100):
            flag("ATT_ARCHIVE_BOMB", "medium", 10, "Possible decompression bomb",
                 f"The archive claims {total_uncompressed:,} bytes uncompressed from {compressed:,} bytes.")

        if info.detected_type.startswith("ooxml"):
            if any(n.endswith("vbaproject.bin") for n in names_lower):
                flag("ATT_MACRO_PRESENT", "high", 30, "Office document contains VBA macros",
                     "The document contains a VBA project (vbaProject.bin).")
            if any(n.endswith(".bin") and "activex" in n for n in names_lower):
                flag("ATT_ACTIVEX", "medium", 15, "Office document contains ActiveX controls",
                     "ActiveX objects can be used to launch code when the document is opened.")
            for rels_name in [n for n in zf.namelist()[:MAX_ARCHIVE_ENTRIES] if n.lower().endswith(".rels")][:30]:
                try:
                    with zf.open(rels_name) as fh:
                        content = fh.read(MAX_ZIP_MEMBER_READ)
                except (zipfile.BadZipFile, OSError, RuntimeError, ValueError, NotImplementedError, zlib.error, EOFError):
                    continue
                if re.search(rb'TargetMode\s*=\s*["\']External["\']', content) and re.search(
                        rb"attachedTemplate|oleObject|frame|subDocument", content, re.IGNORECASE):
                    targets = re.findall(rb'Target\s*=\s*["\']([^"\']{1,500})["\']', content)
                    flag("ATT_REMOTE_TEMPLATE", "high", 25, "Remote template / external object",
                         "The document loads a template or object from the internet when opened "
                         "(template injection / Follina-style attacks).",
                         ", ".join(t.decode("utf-8", "replace") for t in targets[:3]) or rels_name)


def _has_long_base64(text: str, min_len: int = 2000) -> bool:
    # A greedy "+" run scan is linear; a "{2000,}" quantifier would rescan every offset.
    return any(m.end() - m.start() >= min_len for m in _B64_RUN_RE.finditer(text[:3_000_000]))


def _pdf_names(chunk: bytes) -> set[str]:
    names = set()
    for raw in _PDF_NAME_RE.findall(chunk):
        name = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), raw)
        names.add(name.decode("latin-1"))
    return names


def _inspect_pdf(att: ParsedAttachment, flag) -> list[UrlCandidate]:
    data = att.payload
    chunks = [data]
    inflated_total = 0
    for match in list(_PDF_STREAM_RE.finditer(data))[:MAX_PDF_STREAMS]:
        start = match.end()
        end = data.find(b"endstream", start)
        if end == -1:
            break  # no further stream can be terminated either
        try:
            out = zlib.decompressobj().decompress(data[start:end], MAX_PDF_INFLATE_STREAM)
        except zlib.error:
            continue
        inflated_total += len(out)
        chunks.append(out)
        if inflated_total > MAX_PDF_INFLATE_TOTAL:
            break
    names: set[str] = set()
    uris: list[UrlCandidate] = []
    for chunk in chunks:
        names |= _pdf_names(chunk)
        for raw in _PDF_URI_RE.findall(chunk)[:200]:
            uris.append(UrlCandidate(url=raw.decode("latin-1").replace("\\", ""), source=f"attachment:{att.filename}"))
    if names & {"/JavaScript", "/JS"}:
        flag("ATT_PDF_JAVASCRIPT", "high", 25, "PDF contains JavaScript",
             "Embedded JavaScript in PDFs is used for exploits and auto-redirects.")
    if "/Launch" in names:
        flag("ATT_PDF_LAUNCH", "high", 30, "PDF launch action", "The PDF can launch external programs.")
    if "/EmbeddedFile" in names or "/EmbeddedFiles" in names:
        flag("ATT_PDF_EMBEDDED_FILE", "medium", 15, "PDF contains embedded files",
             "Files embedded inside a PDF can hide malware.")
    if names & {"/OpenAction", "/AA"} and names & {"/JavaScript", "/JS", "/Launch", "/URI", "/SubmitForm"}:
        flag("ATT_PDF_AUTO_ACTION", "medium", 15, "PDF performs an action when opened",
             "The PDF triggers an action automatically on open.")
    if "/XFA" in names or "/SubmitForm" in names:
        flag("ATT_PDF_FORM_SUBMIT", "medium", 10, "PDF form submits data",
             "The PDF contains a form that can submit entered data to a remote server.")
    if uris and len(att.payload) < 300_000:
        flag("ATT_PDF_LINK_LURE", "low", 5, "PDF with links",
             "Short PDFs whose main content is a link are a common way to bypass URL scanning in the email body.")
    return uris[:200]


def _inspect_html(att: ParsedAttachment, flag) -> list[UrlCandidate]:
    text = decode_bytes(att.payload[:3_000_000], None)
    report = analyze_html(text)
    source = f"attachment:{att.filename}"
    urls = []
    for link in report.links:
        resolved = resolve_href(link.url, report.base_href)
        if resolved:
            urls.append(UrlCandidate(url=resolved, source=source, anchor_text=link.text))
    urls.extend(extract_text_urls(report.script_text, source))

    if report.password_inputs:
        flag("ATT_HTML_CREDENTIAL_FORM", "critical", 40, "Attachment is a login form",
             "The HTML attachment contains a password field — a local credential-phishing page.")
    elif report.form_count:
        flag("ATT_HTML_FORM", "high", 20, "Attachment contains a web form",
             "The HTML attachment contains a form that sends data to a remote server.")
    smuggling = set(m.group(0).lower() for m in _SMUGGLING_RE.finditer(report.script_text[:500_000]))
    if report.script_count and (smuggling or _has_long_base64(text)):
        flag("ATT_HTML_SMUGGLING", "high", 30, "Obfuscated script / HTML smuggling",
             "The HTML attachment runs obfuscated JavaScript (decoding, blobs, redirects or exfiltration "
             "endpoints) — typical of HTML smuggling and phishing kits.", ", ".join(sorted(smuggling))[:300] or None)
    if report.meta_refresh:
        flag("ATT_HTML_REDIRECT", "medium", 15, "Attachment redirects to a website",
             "The HTML attachment immediately redirects the browser to a remote site.", report.meta_refresh[0])
    if att.filename.lower().endswith(".svg") and report.script_count:
        flag("ATT_SVG_SCRIPT", "high", 25, "SVG image contains script",
             "SVG images can carry JavaScript that runs when opened in a browser.")
    return urls
