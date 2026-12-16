"""Domain / IP helpers: public-suffix handling, IDN decoding, homoglyph skeletons."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from functools import lru_cache

from publicsuffixlist import PublicSuffixList

_PSL_ALL = PublicSuffixList()  # ICANN + private section (github.io, workers.dev, ...)
_PSL_ICANN = PublicSuffixList(only_icann=True)  # used for DMARC organizational domains

_HOST_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,62}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,62}[a-z0-9_])?)*$")

FREEMAIL_DOMAINS = frozenset(
    {
        "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "yahoo.co.in", "ymail.com",
        "rocketmail.com", "outlook.com", "hotmail.com", "hotmail.co.uk", "live.com", "msn.com",
        "aol.com", "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com", "pm.me",
        "gmx.com", "gmx.de", "gmx.net", "mail.com", "zoho.com", "zohomail.com", "yandex.com",
        "yandex.ru", "mail.ru", "inbox.ru", "list.ru", "bk.ru", "tutanota.com", "tuta.io",
        "rediffmail.com", "web.de", "qq.com", "163.com", "126.com", "sina.com", "naver.com",
        "hey.com", "fastmail.com", "mailinator.com", "guerrillamail.com", "10minutemail.com",
        "yopmail.com", "temp-mail.org", "sharklasers.com", "libero.it", "orange.fr", "laposte.net",
        "t-online.de", "seznam.cz", "wp.pl", "o2.pl", "interia.pl", "abv.bg", "cock.li",
    }
)


def normalize_host(host: str | None) -> str:
    if not host:
        return ""
    host = host.strip().strip(".").lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host[:253]


def parse_ip(value: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not value:
        return None
    value = value.strip().strip("[]")
    if value.lower().startswith("ipv6:"):
        value = value[5:]
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def is_ip(host: str) -> bool:
    return parse_ip(host) is not None


def is_public_ip(value: str | None) -> bool:
    ip = parse_ip(value)
    return bool(ip and ip.is_global and not ip.is_multicast)


def parse_obfuscated_ipv4(host: str) -> str | None:
    """Detect integer / hex / octal encoded IPv4 hosts such as ``3232235777`` or ``0x7f.1``."""
    if not host or len(host) > 40:
        return None
    if re.fullmatch(r"\d{8,10}", host):
        n = int(host)
        if 0 <= n <= 0xFFFFFFFF:
            return str(ipaddress.IPv4Address(n))
    if re.fullmatch(r"0x[0-9a-f]{1,8}", host):
        return str(ipaddress.IPv4Address(int(host, 16)))
    parts = host.split(".")
    if 1 < len(parts) <= 4 and all(re.fullmatch(r"0x[0-9a-f]+|0[0-7]+|\d+", p) for p in parts):
        if any(p.startswith("0x") or (p.startswith("0") and len(p) > 1) for p in parts):
            try:
                nums = [int(p, 16) if p.startswith("0x") else int(p, 8) if p.startswith("0") and len(p) > 1 else int(p) for p in parts]
                if len(nums) == 4 and all(0 <= x <= 255 for x in nums):
                    return ".".join(str(x) for x in nums)
            except ValueError:
                return None
    return None


def is_valid_hostname(host: str) -> bool:
    return bool(host) and len(host) <= 253 and bool(_HOST_RE.match(host))


@lru_cache(maxsize=4096)
def registrable_domain(host: str) -> str:
    """eTLD+1 using the full PSL (so ``user.github.io`` is its own registrable domain)."""
    host = normalize_host(host)
    if not host or is_ip(host):
        return host
    try:
        return _PSL_ALL.privatesuffix(host) or host
    except Exception:  # noqa: BLE001  # pragma: no cover - defensive, PSL never raises on str input
        return host


@lru_cache(maxsize=4096)
def organizational_domain(host: str) -> str:
    """DMARC organizational domain (ICANN section of the PSL only)."""
    host = normalize_host(host)
    if not host or is_ip(host):
        return host
    try:
        return _PSL_ICANN.privatesuffix(host) or host
    except Exception:  # noqa: BLE001  # pragma: no cover
        return host


def public_suffix(host: str) -> str:
    host = normalize_host(host)
    try:
        return _PSL_ALL.publicsuffix(host) or ""
    except Exception:  # noqa: BLE001  # pragma: no cover
        return ""


def domain_of_address(address: str) -> str:
    if "@" not in address:
        return ""
    return normalize_host(address.rsplit("@", 1)[1].strip(">").strip())


def is_freemail(domain: str) -> bool:
    return registrable_domain(domain) in FREEMAIL_DOMAINS or domain in FREEMAIL_DOMAINS


# --------------------------------------------------------------------- IDN / homoglyphs
def decode_idn(host: str) -> str:
    """Return the Unicode form of a host; undecodable labels are kept as-is."""
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label[4:].encode("ascii").decode("punycode"))
                continue
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def to_ascii_host(host: str) -> str:
    """Punycode form of a (possibly Unicode) host; labels that cannot be encoded are kept."""
    if host.isascii():
        return host
    labels = []
    for label in host.split("."):
        if label.isascii():
            labels.append(label)
            continue
        try:
            labels.append("xn--" + label.encode("punycode").decode("ascii"))
        except (UnicodeError, ValueError):
            labels.append(label)
    return ".".join(labels)


def char_script(ch: str) -> str:
    if ch.isascii():
        return "LATIN" if ch.isalpha() else "COMMON"
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "UNKNOWN"
    for script in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "ARABIC", "CHEROKEE",
                   "CJK", "HIRAGANA", "KATAKANA", "HANGUL", "THAI", "DEVANAGARI", "GEORGIAN"):
        if name.startswith(script):
            return script
    if unicodedata.category(ch).startswith(("N", "P", "S", "Z")):
        return "COMMON"
    return name.split(" ", 1)[0]


def scripts_in(label: str) -> set[str]:
    return {s for s in (char_script(c) for c in label) if s != "COMMON"}


def has_mixed_scripts(host_unicode: str) -> bool:
    """True if any single label mixes Latin with a confusable script (classic homograph)."""
    for label in host_unicode.split("."):
        scripts = scripts_in(label)
        if len(scripts) > 1 and scripts & {"LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"}:
            return True
        # whole-label Cyrillic/Greek made only of Latin look-alikes (e.g. "аррӏе")
        if scripts and scripts <= {"CYRILLIC", "GREEK"} and skeleton(label).isascii():
            return True
    return False


# Unicode look-alikes -> ASCII (subset of Unicode TR39 confusables relevant to domains)
_CONFUSABLES = {
    "а": "a", "ɑ": "a", "α": "a", "à": "a", "á": "a", "â": "a", "ä": "a", "å": "a", "ã": "a",
    "Ь": "b", "ь": "b", "Ƅ": "b", "ḃ": "b",
    "с": "c", "ϲ": "c", "ç": "c", "ć": "c",
    "ԁ": "d", "ɗ": "d", "đ": "d",
    "е": "e", "ё": "e", "ε": "e", "è": "e", "é": "e", "ê": "e", "ë": "e", "ė": "e", "ҽ": "e",
    "ɡ": "g", "ġ": "g", "ğ": "g",
    "һ": "h",
    "і": "i", "ı": "i", "ɩ": "i", "ι": "i", "ì": "i", "í": "i", "î": "i", "ï": "i", "ӏ": "l",
    "ј": "j", "ϳ": "j",
    "κ": "k", "к": "k",
    "ⅼ": "l", "ł": "l", "ŀ": "l",
    "м": "m", "ṃ": "m",
    "ո": "n", "п": "n", "ñ": "n", "ń": "n",
    "о": "o", "ο": "o", "օ": "o", "ò": "o", "ó": "o", "ô": "o", "ö": "o", "õ": "o", "ø": "o", "σ": "o",
    "р": "p", "ρ": "p",
    "ԛ": "q",
    "г": "r",
    "ѕ": "s", "ś": "s", "š": "s",
    "т": "t", "τ": "t",
    "υ": "u", "ս": "u", "ù": "u", "ú": "u", "û": "u", "ü": "u",
    "ν": "v", "ѵ": "v",
    "ԝ": "w", "ѡ": "w", "ω": "w",
    "х": "x", "χ": "x",
    "у": "y", "ү": "y", "ý": "y", "ÿ": "y",
    "ᴢ": "z", "ż": "z", "ž": "z",
}
# ASCII look-alikes commonly used in typo-squats
_ASCII_SWAPS = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("3", "e"),
                ("4", "a"), ("5", "s"), ("7", "t"), ("8", "b"), ("9", "g"), ("$", "s"), ("@", "a"),
                ("!", "i"), ("|", "l"), ("i", "l"))


@lru_cache(maxsize=8192)
def unconfuse(text: str) -> str:
    """Lower-case and map Unicode look-alikes / diacritics to ASCII (keeps ASCII as-is)."""
    text = unicodedata.normalize("NFKC", text.lower())
    text = "".join(_CONFUSABLES.get(c, c) for c in text)
    text = unicodedata.normalize("NFKD", text)
    return "".join(c for c in text if not unicodedata.combining(c))


@lru_cache(maxsize=8192)
def skeleton(text: str) -> str:
    """Canonical form for look-alike comparison: :func:`unconfuse` + ASCII swaps (``rn``->``m``, ``1``->``l``)."""
    text = unconfuse(text)
    for src, dst in _ASCII_SWAPS:
        text = text.replace(src, dst)
    return text


def levenshtein(a: str, b: str, max_distance: int = 3) -> int:
    """Bounded Levenshtein distance (returns ``max_distance + 1`` when exceeded)."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > max_distance:
        return max_distance + 1
    if len(a) > 64 or len(b) > 64:
        return max_distance + 1
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        row_min = i
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            value = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            current.append(value)
            row_min = min(row_min, value)
        if row_min > max_distance:
            return max_distance + 1
        previous = current
    return previous[-1]


def domain_label(registrable: str) -> str:
    """The registrable label without its public suffix (``paypal`` for ``paypal.co.uk``)."""
    suffix = public_suffix(registrable)
    if suffix and registrable.endswith("." + suffix):
        return registrable[: -len(suffix) - 1]
    return registrable.split(".", 1)[0]


def label_tokens(label: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", label.lower()) if t]
