"""Hardened RFC 5322 / MIME parsing.

Design notes
* Uses the stdlib parser with the ``compat32`` policy: the most battle-tested code path,
  and header values stay raw strings until *we* decide to decode them (encoded display
  names are decoded *after* address parsing so a decoded comma or quote cannot change
  how addresses are split).
* Walks the MIME tree iteratively with explicit limits on part count and depth.
* Never executes, renders or fetches anything.
"""

from __future__ import annotations

import codecs
import re
from dataclasses import dataclass, field
from email import policy
from email.errors import MessageError
from email.header import Header, decode_header, make_header
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses

from ..models import Address
from .domains import domain_of_address

MAX_HEADERS = 1000
MAX_HEADER_VALUE = 16 * 1024
MAX_PARTS = 300
MAX_DEPTH = 12
MAX_TEXT_CHARS = 2_000_000
MAX_EMBEDDED = 3


class EmailParseError(ValueError):
    """The input could not be interpreted as an email message."""


@dataclass
class ParsedAttachment:
    filename: str
    content_type: str
    payload: bytes
    is_inline: bool = False
    content_id: str | None = None


@dataclass
class ParsedEmail:
    raw: bytes
    message: Message
    headers: list[tuple[str, str]]
    subject: str = ""
    from_address: Address = field(default_factory=Address)
    from_count: int = 0
    sender: Address | None = None
    reply_to: list[Address] = field(default_factory=list)
    to: list[Address] = field(default_factory=list)
    cc: list[Address] = field(default_factory=list)
    return_path: str | None = None
    date: str | None = None
    message_id: str | None = None
    text_bodies: list[str] = field(default_factory=list)
    html_bodies: list[str] = field(default_factory=list)
    attachments: list[ParsedAttachment] = field(default_factory=list)
    embedded: list[bytes] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    has_headers: bool = True

    def header_values(self, name: str) -> list[str]:
        lname = name.lower()
        return [v for n, v in self.headers if n.lower() == lname]

    def first_header(self, name: str) -> str | None:
        values = self.header_values(name)
        return values[0] if values else None

    @property
    def text(self) -> str:
        return "\n\n".join(self.text_bodies)

    @property
    def html(self) -> str:
        return "\n".join(self.html_bodies)


# ------------------------------------------------------------------ decoding helpers
def safe_charset(charset: str | None) -> str:
    if not charset:
        return "utf-8"
    charset = charset.strip().strip('"').lower()
    if charset in ("unknown-8bit", "x-unknown", "8bit", "default"):
        return "utf-8"
    try:
        info = codecs.lookup(charset)
    except (LookupError, ValueError):
        return "utf-8"
    # Only real text encodings (not rot13 / base64 / zlib "transform" codecs).
    if not getattr(info, "_is_text_encoding", True):
        return "utf-8"
    return info.name


def decode_bytes(data: bytes, charset: str | None) -> str:
    try:
        return data.decode(safe_charset(charset), errors="replace")
    except (LookupError, ValueError):
        return data.decode("utf-8", errors="replace")


def _unfold(value: str) -> str:
    return re.sub(r"\r?\n[ \t]+", " ", value).replace("\r", "").replace("\n", " ")


def header_to_str(value: object) -> str:
    """Raw (still RFC 2047 encoded) header value as text, bounded in size."""
    if isinstance(value, Header):
        try:
            parts = []
            for chunk, charset in decode_header(value):
                parts.append(decode_bytes(chunk, charset) if isinstance(chunk, bytes) else chunk)
            text = "".join(parts)
        except (MessageError, LookupError, ValueError, UnicodeError, TypeError):
            text = str(value)
    else:
        text = str(value)
    # Surrogate-escaped raw 8-bit bytes -> best effort UTF-8
    if any("\udc80" <= ch <= "\udcff" for ch in text):
        text = text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    return _unfold(text[:MAX_HEADER_VALUE])


def decode_mime_words(value: str) -> str:
    """Decode RFC 2047 encoded-words (``=?utf-8?b?...?=``) safely."""
    value = value[:MAX_HEADER_VALUE]
    if "=?" not in value:
        return value
    try:
        return str(make_header(decode_header(value)))
    except (MessageError, LookupError, ValueError, UnicodeError, TypeError):
        pass
    try:
        out = []
        for chunk, charset in decode_header(value):
            out.append(decode_bytes(chunk, charset) if isinstance(chunk, bytes) else chunk)
        return "".join(out)
    except (MessageError, LookupError, ValueError, UnicodeError, TypeError):  # malformed encoded words
        return value


def parse_addresses(raw_values: list[str]) -> list[Address]:
    if not raw_values:
        return []
    try:
        pairs = getaddresses([v[:MAX_HEADER_VALUE] for v in raw_values], strict=True)
    except (TypeError, ValueError, IndexError):
        pairs = []
    result: list[Address] = []
    for name, addr in pairs[:100]:
        if not name and not addr:
            continue
        addr = addr.strip().lower()
        result.append(
            Address(display_name=decode_mime_words(name).strip()[:500], address=addr[:320], domain=domain_of_address(addr))
        )
    if not result:
        # Unparseable -> keep the visible text so analysts still see something.
        joined = decode_mime_words(" ".join(raw_values))[:500]
        match = re.search(r"[\w.+'-]{1,64}@[\w.-]{1,253}", joined)
        addr = match.group(0).lower() if match else ""
        result.append(Address(display_name=joined, address=addr, domain=domain_of_address(addr)))
    return result


def _clean_filename(name: str) -> str:
    name = decode_mime_words(name)
    # strip path components and control chars; keep bidi controls (detected later)
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if ch >= " " or ch == "\t")
    return name.strip()[:255] or "unnamed"


# ------------------------------------------------------------------ main entry point
def parse_email(raw: bytes, max_bytes: int) -> ParsedEmail:
    if not raw or not raw.strip():
        raise EmailParseError("The input is empty.")
    if len(raw) > max_bytes:
        raise EmailParseError("The email exceeds the maximum allowed size.")
    if raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        raise EmailParseError(
            "This looks like an Outlook .msg file. Please save the email as .eml or paste its source."
        )

    # Tolerate pasted text with leading blank lines / BOM
    raw = raw.lstrip(b"\xef\xbb\xbf").lstrip(b"\r\n")
    try:
        message = BytesParser(policy=policy.compat32).parsebytes(raw)
    except (RecursionError, MemoryError) as exc:
        raise EmailParseError("The MIME structure is too deeply nested to analyze safely.") from exc
    except Exception as exc:
        raise EmailParseError("The input could not be parsed as an email message.") from exc

    warnings: list[str] = []
    items = message.items()
    if len(items) > MAX_HEADERS:
        warnings.append(f"Only the first {MAX_HEADERS} of {len(items)} headers were analyzed.")
    headers = [(str(name)[:200], header_to_str(value)) for name, value in items[:MAX_HEADERS]]

    parsed = ParsedEmail(raw=raw, message=message, headers=headers, warnings=warnings)
    parsed.has_headers = bool(headers) and any(n.lower() in ("from", "received", "subject", "to", "date") for n, _ in headers)
    if not parsed.has_headers:
        warnings.append("No email headers were found; only the body could be analyzed.")

    parsed.subject = decode_mime_words(parsed.first_header("Subject") or "")[:1000]
    from_values = parsed.header_values("From")
    from_list = parse_addresses(from_values)
    parsed.from_count = len(from_list) + max(0, len(from_values) - 1)
    parsed.from_address = from_list[0] if from_list else Address()
    sender = parse_addresses(parsed.header_values("Sender"))
    parsed.sender = sender[0] if sender else None
    parsed.reply_to = parse_addresses(parsed.header_values("Reply-To"))
    parsed.to = parse_addresses(parsed.header_values("To"))
    parsed.cc = parse_addresses(parsed.header_values("Cc"))
    rp = parsed.first_header("Return-Path")
    if rp is not None:
        rp_clean = rp.strip().strip("<>").strip().lower()
        parsed.return_path = rp_clean[:320]
    date = parsed.first_header("Date")
    parsed.date = date.strip()[:200] if date else None
    mid = parsed.first_header("Message-ID")
    parsed.message_id = mid.strip()[:500] if mid else None

    _walk_parts(parsed)
    return parsed


def _walk_parts(parsed: ParsedEmail) -> None:
    stack: list[tuple[Message, int]] = [(parsed.message, 0)]
    count = 0
    text_chars = 0
    while stack:
        part, depth = stack.pop()
        count += 1
        if count > MAX_PARTS:
            parsed.warnings.append(f"MIME part limit ({MAX_PARTS}) reached; remaining parts were skipped.")
            break
        if depth > MAX_DEPTH:
            parsed.warnings.append("MIME nesting limit reached; deeper parts were skipped.")
            continue
        try:
            ctype = part.get_content_type().lower()
        except Exception:  # noqa: BLE001
            ctype = "application/octet-stream"

        if ctype.startswith("message/") and part.is_multipart():
            if ctype not in ("message/rfc822", "message/global"):
                continue  # e.g. delivery-status header blocks, not real messages
            payload = part.get_payload()
            inner = payload[0] if isinstance(payload, list) and payload else None
            if isinstance(inner, Message):
                try:
                    raw_inner = inner.as_bytes(policy=policy.compat32)
                except Exception:  # noqa: BLE001
                    raw_inner = b""
                if raw_inner and len(parsed.embedded) < MAX_EMBEDDED:
                    parsed.embedded.append(raw_inner)
                name = _clean_filename(part.get_filename() or "") if part.get_filename() else "forwarded-message.eml"
                parsed.attachments.append(ParsedAttachment(filename=name, content_type="message/rfc822", payload=raw_inner))
            continue

        if part.is_multipart():
            payload = part.get_payload()
            if isinstance(payload, list):
                for child in reversed(payload):
                    if isinstance(child, Message):
                        stack.append((child, depth + 1))
            continue

        try:
            disposition = (part.get_content_disposition() or "").lower()
        except Exception:  # noqa: BLE001
            disposition = ""
        try:
            raw_name = part.get_filename()
        except Exception:  # noqa: BLE001
            raw_name = None
        filename = _clean_filename(raw_name) if raw_name else ""
        try:
            data = part.get_payload(decode=True) or b""
        except Exception:  # noqa: BLE001
            data = b""
            parsed.warnings.append("A MIME part could not be decoded.")

        is_body_text = ctype in ("text/plain", "text/html") and disposition != "attachment" and not filename
        if is_body_text:
            try:
                charset = part.get_content_charset()
            except Exception:  # noqa: BLE001
                charset = None
            text = decode_bytes(data, charset)
            remaining = MAX_TEXT_CHARS - text_chars
            if remaining <= 0:
                parsed.warnings.append("Body text limit reached; some text parts were skipped.")
                continue
            text = text[:remaining]
            text_chars += len(text)
            (parsed.html_bodies if ctype == "text/html" else parsed.text_bodies).append(text)
            continue

        if not filename:
            ext = {"text/calendar": "ics", "image/png": "png", "image/jpeg": "jpg", "image/gif": "gif",
                   "application/pdf": "pdf"}.get(ctype, "bin")
            filename = f"unnamed-part-{count}.{ext}"
        cid = part.get("Content-ID")
        parsed.attachments.append(
            ParsedAttachment(
                filename=filename,
                content_type=ctype,
                payload=data,
                is_inline=disposition == "inline" or (cid is not None and disposition != "attachment"),
                content_id=header_to_str(cid).strip("<> ")[:200] if cid else None,
            )
        )
