"""Safe HTML inspection with the stdlib tokenizer.

Nothing is rendered, executed or fetched: the parser only records links, forms,
scripts, hidden text and produces a plain-text version for display.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

MAX_HTML_CHARS = 3_000_000
MAX_LINKS = 3000
MAX_SCRIPT_CHARS = 200_000

_BLOCK_TAGS = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table", "section",
               "article", "header", "footer", "blockquote", "hr", "ul", "ol", "td", "th"}
_VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
              "source", "track", "wbr"}
_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0*(?:\.\d+)?(?:px|pt|em|rem)?\s*(?:;|$|!)"
    r"|font-size\s*:\s*[01]px|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|max-height\s*:\s*0|height\s*:\s*0(?:px)?\s*;.*overflow\s*:\s*hidden"
    r"|mso-hide\s*:\s*all",
    re.IGNORECASE,
)
_URL_ATTRS = {
    "a": ("href",), "area": ("href",), "img": ("src",), "form": ("action",), "iframe": ("src",),
    "frame": ("src",), "embed": ("src",), "object": ("data",), "script": ("src",), "link": ("href",),
    "button": ("formaction",), "input": ("formaction", "src"), "video": ("src", "poster"),
    "audio": ("src",), "source": ("src",), "base": ("href",), "body": ("background",),
    "table": ("background",), "td": ("background",),
}


@dataclass
class HtmlLink:
    url: str
    tag: str
    attr: str
    text: str = ""


@dataclass
class HtmlReport:
    links: list[HtmlLink] = field(default_factory=list)
    text: str = ""
    hidden_text: str = ""
    form_count: int = 0
    password_inputs: int = 0
    input_count: int = 0
    script_count: int = 0
    script_text: str = ""
    iframe_count: int = 0
    image_count: int = 0
    tracking_pixels: int = 0
    meta_refresh: list[str] = field(default_factory=list)
    base_href: str | None = None
    event_handlers: int = 0
    truncated: bool = False


class _Extractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.report = HtmlReport()
        self._text: list[str] = []
        self._hidden: list[str] = []
        self._hidden_stack: list[str] = []
        self._skip_depth = 0  # inside <script>/<style>/<title>/<head> text
        self._current_anchor: HtmlLink | None = None
        self._anchor_text: list[str] = []
        self._in_script = False
        self._script_chars = 0

    # -- helpers
    def _add_link(self, url: str | None, tag: str, attr: str) -> HtmlLink | None:
        if not url or len(self.report.links) >= MAX_LINKS:
            return None
        url = url.strip()
        if not url or url.startswith("#"):
            return None
        link = HtmlLink(url=url[:4096], tag=tag, attr=attr)
        self.report.links.append(link)
        return link

    # -- HTMLParser callbacks
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if any(k.startswith("on") for k in attr_map):
            self.report.event_handlers += 1

        style = attr_map.get("style", "")[:2000]  # bound regex work per attribute
        hidden = bool(style and _HIDDEN_STYLE.search(style)) or "hidden" in attr_map
        if hidden and tag not in _VOID_TAGS:
            self._hidden_stack.append(tag)

        if tag in ("script", "style", "title", "noscript", "template"):
            self._skip_depth += 1
        if tag == "script":
            self.report.script_count += 1
            self._in_script = True
        elif tag == "form":
            self.report.form_count += 1
        elif tag == "input":
            self.report.input_count += 1
            if attr_map.get("type", "").lower() == "password":
                self.report.password_inputs += 1
        elif tag in ("iframe", "frame"):
            self.report.iframe_count += 1
        elif tag == "img":
            self.report.image_count += 1
            w, h = attr_map.get("width", "").strip(), attr_map.get("height", "").strip()
            if w in ("0", "1", "1px", "0px") and h in ("0", "1", "1px", "0px"):
                self.report.tracking_pixels += 1
        elif tag == "meta" and attr_map.get("http-equiv", "").lower() == "refresh":
            content = attr_map.get("content", "")
            match = re.search(r"url\s*=\s*['\"]?([^'\"\s>]+)", content, re.IGNORECASE)
            if match:
                self.report.meta_refresh.append(match.group(1)[:2048])
                self._add_link(match.group(1), "meta", "refresh")
        elif tag == "base" and attr_map.get("href"):
            self.report.base_href = attr_map["href"][:2048]

        for attr in _URL_ATTRS.get(tag, ()):
            if attr in attr_map:
                link = self._add_link(attr_map[attr], tag, attr)
                if tag == "a" and link is not None:
                    self._current_anchor = link
                    self._anchor_text = []
        if tag in _BLOCK_TAGS:
            self._text.append("\n")
        if tag == "img" and self._current_anchor is not None and attr_map.get("alt"):
            self._anchor_text.append(attr_map["alt"])

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() not in _VOID_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in ("script", "style", "title", "noscript", "template") and self._skip_depth > 0:
            self._skip_depth -= 1
        if tag == "script":
            self._in_script = False
        if tag == "a" and self._current_anchor is not None:
            self._current_anchor.text = " ".join("".join(self._anchor_text).split())[:500]
            self._current_anchor = None
            self._anchor_text = []
        if tag in ("a", "td", "th", "span", "button", "label", "img"):
            # keep adjacent inline elements apart so "...apple.com" + "Sign in" never fuse into one token
            self._text.append(" ")
        if self._hidden_stack and self._hidden_stack[-1] == tag:
            self._hidden_stack.pop()
        if tag in _BLOCK_TAGS:
            self._text.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_script:
            if self._script_chars < MAX_SCRIPT_CHARS:
                chunk = data[: MAX_SCRIPT_CHARS - self._script_chars]
                self.report.script_text += chunk
                self._script_chars += len(chunk)
            return
        if self._skip_depth:
            return
        if self._current_anchor is not None:
            self._anchor_text.append(data)
        if self._hidden_stack:
            self._hidden.append(data)
        else:
            self._text.append(data)


def analyze_html(html: str) -> HtmlReport:
    extractor = _Extractor()
    truncated = len(html) > MAX_HTML_CHARS
    try:
        extractor.feed(html[:MAX_HTML_CHARS])
        extractor.close()
    # Malformed markup must never crash the analysis; whatever was parsed so far is kept.
    except Exception:  # noqa: BLE001, S110  # nosec B110
        pass
    report = extractor.report
    report.truncated = truncated
    report.text = _normalize_text("".join(extractor._text))
    report.hidden_text = _normalize_text(" ".join(extractor._hidden))
    if extractor._current_anchor is not None:
        extractor._current_anchor.text = " ".join("".join(extractor._anchor_text).split())[:500]
    return report


def _normalize_text(text: str) -> str:
    lines = [" ".join(line.split()) for line in text.splitlines()]
    out: list[str] = []
    blank = False
    for line in lines:
        if not line:
            if not blank and out:
                out.append("")
            blank = True
            continue
        out.append(line)
        blank = False
    return "\n".join(out).strip()
