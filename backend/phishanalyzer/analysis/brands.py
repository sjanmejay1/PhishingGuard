"""Frequently impersonated brands and reference lists of abused infrastructure.

``domains`` are registrable domains that legitimately belong to (or are operated for) the
brand, including infrastructure domains such as ``amazonaws.com``. Owning a domain only
suppresses *impersonation* findings — abuse of shared hosting is detected separately.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from .domains import decode_idn, domain_label, label_tokens, levenshtein, registrable_domain, skeleton, unconfuse


@dataclass(frozen=True)
class Brand:
    name: str
    keywords: tuple[str, ...]
    domains: tuple[str, ...]  # ordered: the first entry is the brand's primary domain


def _b(name: str, keywords: list[str], domains: list[str]) -> Brand:
    return Brand(name, tuple(k.lower() for k in keywords), tuple(d.lower() for d in domains))


BRANDS: tuple[Brand, ...] = (
    _b("PayPal", ["paypal"], ["paypal.com", "paypal.me", "paypalobjects.com", "paypal-communication.com"]),
    _b("Microsoft", ["microsoft", "office 365", "office365", "microsoft 365", "onedrive", "sharepoint", "outlook", "hotmail"],
       ["microsoft.com", "office.com", "office365.com", "outlook.com", "live.com", "hotmail.com", "microsoftonline.com",
        "sharepoint.com", "onedrive.com", "1drv.ms", "microsoft365.com", "azure.com", "msn.com", "skype.com",
        "windows.com", "bing.com", "xbox.com", "microsoftstore.com", "office.net", "sharepointonline.com",
        "microsoftonline-p.com", "outlook.office365.com", "onmicrosoft.com"]),
    _b("Apple", ["apple", "icloud", "itunes", "apple id", "app store"], ["apple.com", "icloud.com", "me.com", "mac.com", "itunes.com"]),
    _b("Amazon", ["amazon", "aws", "prime video"],
       ["amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazon.ca", "amazon.co.jp", "amazon.fr", "amazon.it",
        "amazon.es", "amazon.com.au", "amazon.com.br", "amazon.nl", "amazon.com.mx", "primevideo.com", "aws.com",
        "amazonaws.com", "amazonses.com", "amazontrust.com", "media-amazon.com"]),
    _b("Google", ["google", "gmail", "google drive", "google docs", "youtube"],
       ["google.com", "gmail.com", "googlemail.com", "youtube.com", "google.co.in", "google.co.uk", "withgoogle.com",
        "goo.gl", "g.co", "googleapis.com", "gstatic.com", "googleusercontent.com", "google-analytics.com",
        "googletagmanager.com", "googlesyndication.com", "googleadservices.com", "googlegroups.com", "youtu.be"]),
    _b("Netflix", ["netflix"], ["netflix.com", "netflix.net"]),
    _b("Meta", ["facebook", "instagram", "whatsapp", "meta business", "meta support"],
       ["facebook.com", "facebookmail.com", "fb.com", "meta.com", "instagram.com", "whatsapp.com", "metamail.com", "fbcdn.net"]),
    _b("LinkedIn", ["linkedin"], ["linkedin.com", "licdn.com"]),
    _b("DHL", ["dhl"], ["dhl.com", "dhl.de", "dhl.co.uk", "dhl.fr", "dhl.nl", "dhl.co.in"]),
    _b("FedEx", ["fedex"], ["fedex.com"]),
    _b("UPS", ["ups"], ["ups.com"]),
    _b("USPS", ["usps"], ["usps.com", "usps.gov"]),
    _b("DocuSign", ["docusign"], ["docusign.com", "docusign.net"]),
    _b("Dropbox", ["dropbox"], ["dropbox.com", "dropboxmail.com", "dropboxusercontent.com"]),
    _b("Adobe", ["adobe", "adobe sign", "acrobat"], ["adobe.com", "adobesign.com", "echosign.com", "adobelogin.com"]),
    _b("Wells Fargo", ["wells fargo", "wellsfargo"], ["wellsfargo.com"]),
    _b("Bank of America", ["bank of america", "bankofamerica"], ["bankofamerica.com", "bofa.com"]),
    _b("Chase", ["chase bank", "jpmorgan chase", "chase online"], ["chase.com", "jpmorgan.com", "jpmorganchase.com"]),
    _b("Citi", ["citibank"], ["citi.com", "citibank.com"]),
    _b("HSBC", ["hsbc"], ["hsbc.com", "hsbc.co.uk", "hsbc.co.in", "hsbc.com.hk"]),
    _b("American Express", ["american express", "amex"], ["americanexpress.com", "aexp.com"]),
    _b("Coinbase", ["coinbase"], ["coinbase.com"]),
    _b("Binance", ["binance"], ["binance.com"]),
    _b("MetaMask", ["metamask"], ["metamask.io"]),
    _b("Steam", ["steam", "steam support", "steamcommunity", "steampowered"], ["steampowered.com", "steamcommunity.com"]),
    _b("Spotify", ["spotify"], ["spotify.com"]),
    _b("Zoom", ["zoom video", "zoom meeting"], ["zoom.us", "zoom.com"]),
    _b("Slack", ["slack"], ["slack.com"]),
    _b("IRS", ["internal revenue service", "irs"], ["irs.gov"]),
    _b("HMRC", ["hmrc"], ["hmrc.gov.uk", "service.gov.uk"]),
    _b("X / Twitter", ["twitter"], ["twitter.com", "x.com"]),
    _b("Yahoo", ["yahoo"], ["yahoo.com"]),
    _b("eBay", ["ebay"], ["ebay.com", "ebay.co.uk", "ebay.de"]),
    _b("Walmart", ["walmart"], ["walmart.com"]),
    _b("Norton", ["norton", "nortonlifelock"], ["norton.com", "nortonlifelock.com", "gen.digital"]),
    _b("McAfee", ["mcafee"], ["mcafee.com"]),
    _b("Geek Squad", ["geek squad", "geeksquad"], ["geeksquad.com", "bestbuy.com"]),
    _b("WeTransfer", ["wetransfer"], ["wetransfer.com"]),
    _b("Intuit", ["intuit", "quickbooks", "turbotax"], ["intuit.com", "quickbooks.com", "turbotax.com"]),
    _b("Booking.com", ["booking.com"], ["booking.com"]),
    _b("Airbnb", ["airbnb"], ["airbnb.com"]),
    _b("State Bank of India", ["state bank of india", "onlinesbi", "sbi"], ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"]),
    _b("HDFC Bank", ["hdfc bank", "hdfcbank"], ["hdfcbank.com", "hdfcbank.net", "hdfc.com"]),
    _b("ICICI Bank", ["icici bank", "icicibank"], ["icicibank.com"]),
    _b("Axis Bank", ["axis bank", "axisbank"], ["axisbank.com"]),
    _b("Paytm", ["paytm"], ["paytm.com"]),
    _b("Flipkart", ["flipkart"], ["flipkart.com"]),
    _b("AT&T", ["at&t"], ["att.com", "att.net"]),
    _b("Verizon", ["verizon"], ["verizon.com"]),
)

URL_SHORTENERS = frozenset(
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
        "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "bl.ink", "short.io", "lnkd.in", "v.gd",
        "qrco.de", "qr.codes", "shorte.st", "adf.ly", "bc.vc", "soo.gd", "clck.ru", "u.to", "x.co",
        "trib.al", "linktr.ee", "tiny.one", "surl.li", "urlz.fr", "2no.co", "gg.gg", "1url.cz",
    }
)

# Platforms where anyone can host content -> frequently abused for phishing pages.
FREE_HOSTING_SUFFIXES = (
    "workers.dev", "pages.dev", "r2.dev", "web.app", "firebaseapp.com", "appspot.com", "glitch.me",
    "netlify.app", "vercel.app", "github.io", "gitlab.io", "000webhostapp.com", "weebly.com",
    "wixsite.com", "square.site", "godaddysites.com", "webflow.io", "blogspot.com",
    "sites.google.com", "script.google.com", "storage.googleapis.com", "firebasestorage.googleapis.com",
    "googleusercontent.com", "blob.core.windows.net", "web.core.windows.net", "azurewebsites.net",
    "s3.amazonaws.com", "amazonaws.com", "ipfs.io", "dweb.link", "cloudflare-ipfs.com", "ngrok.io",
    "ngrok-free.app", "ngrok.app", "trycloudflare.com", "duckdns.org", "ddns.net", "no-ip.org", "hopto.org",
    "herokuapp.com", "onrender.com", "replit.app", "repl.co", "fly.dev", "surge.sh", "tiiny.site",
    "myftpupload.com", "mystrikingly.com", "jimdosite.com", "yolasite.com", "carrd.co", "notion.site",
    "framer.website", "typeform.com", "jotform.com", "formstack.com", "wufoo.com", "forms.gle",
    "123formbuilder.com", "canva.site", "zohopublic.com", "backblazeb2.com", "linodeobjects.com",
    "digitaloceanspaces.com", "cprapid.com", "translate.goog",
)
FILE_SHARING_SUFFIXES = (
    "dropbox.com", "dropboxusercontent.com", "wetransfer.com", "we.tl", "onedrive.live.com", "1drv.ms",
    "sharepoint.com", "drive.google.com", "docs.google.com", "box.com", "mega.nz", "mediafire.com",
    "sendspace.com", "files.fm", "filetransfer.io", "transfer.sh", "gofile.io", "pcloud.link",
    "4shared.com",
)
# Email service providers' click trackers: href domain legitimately differs from link text.
ESP_TRACKING_SUFFIXES = (
    "list-manage.com", "mcusercontent.com", "sendgrid.net", "mandrillapp.com", "hubspotlinks.com",
    "hs-sites.com", "hubspotemail.net", "mailgun.org", "sparkpostmail.com", "exacttarget.com", "exct.net",
    "constantcontact.com", "rs6.net", "klaviyo.com", "klclick.com", "klclick1.com", "createsend.com",
    "cmail19.com", "cmail20.com", "awstrack.me", "mailchimp.com", "sendibt2.com", "sendinblue.com",
    "brevo.com", "mjt.lu", "mailjet.com", "substack.com", "convertkit-mail.com", "convertkit-mail2.com",
    "ck.page", "beehiiv.com", "emltrk.com", "mktoweb.com", "pardot.com", "eloqua.com", "en25.com",
    "postmarkapp.com", "mailerlite.com", "lnks.gd", "mimecast.com", "mimecastprotect.com",
)

SUSPICIOUS_TLDS = frozenset(
    {
        "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "country", "kim",
        "work", "rest", "cam", "icu", "buzz", "monster", "sbs", "cfd", "lol", "quest", "bar", "beauty",
        "hair", "mom", "autos", "boats", "skin", "makeup", "loan", "racing", "win", "review", "date",
        "party", "trade", "webcam", "science", "accountant", "download", "stream", "gdn", "men", "bid",
        "cyou", "su", "best", "fit", "uno", "pw", "ws", "bond", "ooo", "pics", "help", "support",
    }
)

DANGEROUS_EXTENSIONS = frozenset(
    {
        "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "ps1",
        "psm1", "psd1", "msi", "msp", "mst", "jar", "lnk", "cpl", "reg", "dll", "iso", "img", "vhd", "vhdx",
        "one", "onepkg", "chm", "scf", "url", "appx", "appxbundle", "msix", "msixbundle", "appinstaller",
        "application", "gadget", "inf", "sct", "xll", "library-ms", "search-ms", "settingcontent-ms",
        "apk", "app", "dmg", "pkg", "sh", "run", "elf", "ws", "wsc", "msc", "diagcab", "xbap",
        "website", "accde", "ade", "adp", "mde", "pyc", "ocx", "sys", "drv", "udl", "rdp", "iqy", "slk",
    }
)
HTML_EXTENSIONS = frozenset({"html", "htm", "shtml", "xhtml", "mht", "mhtml", "svg", "xht", "shtm"})
MACRO_EXTENSIONS = frozenset({"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppsm", "ppam", "sldm", "xlsb"})
ARCHIVE_EXTENSIONS = frozenset({"zip", "rar", "7z", "gz", "tgz", "bz2", "xz", "tar", "cab", "ace", "arj", "lzh", "z", "zipx", "uue", "r00"})
DOCUMENT_LIKE_EXTENSIONS = frozenset(
    {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif",
     "csv", "odt", "ods", "mp3", "mp4", "wav", "html", "htm", "xml", "eml", "msg", "zip"}
)


def host_matches_suffix(host: str, suffixes: tuple[str, ...] | frozenset[str]) -> str | None:
    for suffix in suffixes:
        if host == suffix or host.endswith("." + suffix):
            return suffix
    return None


@lru_cache(maxsize=1)
def _all_brand_domains() -> frozenset[str]:
    return frozenset(d for b in BRANDS for d in b.domains)


def brand_owns_domain(domain: str) -> Brand | None:
    reg = registrable_domain(domain)
    for brand in BRANDS:
        if reg in brand.domains or domain in brand.domains:
            return brand
    return None


def is_known_brand_domain(domain: str) -> bool:
    reg = registrable_domain(domain)
    return reg in _all_brand_domains() or domain in _all_brand_domains()


@lru_cache(maxsize=512)
def _keyword_pattern(keyword: str) -> re.Pattern[str]:
    return re.compile(r"(?<![a-z0-9])" + re.escape(keyword) + r"(?![a-z0-9])")


def brands_mentioned(text: str, min_keyword_len: int = 0) -> list[Brand]:
    """Brands whose keywords appear (word-bounded, homoglyph-normalised) in ``text``.

    ``min_keyword_len`` skips short single-word keywords (``ups``, ``irs``) that are too
    ambiguous in free text; multi-word keywords are always considered.
    """
    sample = unconfuse(text[:20_000])
    hits: list[Brand] = []
    for brand in BRANDS:
        for keyword in brand.keywords:
            if " " not in keyword and len(keyword) < min_keyword_len:
                continue
            if _keyword_pattern(keyword).search(sample):
                hits.append(brand)
                break
    return hits


@dataclass(frozen=True)
class Lookalike:
    brand: Brand
    legit_domain: str
    kind: str  # "homoglyph" | "typo" | "other_tld"


def lookalike_brand(domain: str) -> Lookalike | None:
    """Detect typo-squats / homoglyphs of brand domains (``paypa1.com``, ``rnicrosoft.com``)."""
    reg = registrable_domain(domain)
    if not reg or is_known_brand_domain(reg):
        return None
    label = decode_idn(domain_label(reg))
    if len(label) < 3:
        return None
    candidate = skeleton(label)
    tld = reg.rsplit(".", 1)[-1]
    for brand in BRANDS:
        for legit in brand.domains:
            legit_label = domain_label(legit)
            if len(legit_label) < 4:
                continue
            if label == legit_label:
                # Same name on another TLD: ccTLD variants are usually the brand's own sites.
                if len(tld) == 2:
                    continue
                return Lookalike(brand, legit, "other_tld")
            legit_skeleton = skeleton(legit_label)
            if candidate == legit_skeleton:
                return Lookalike(brand, legit, "homoglyph")
            if len(legit_label) >= 6 and len(candidate) >= 5 and levenshtein(candidate, legit_skeleton, 1) <= 1:
                return Lookalike(brand, legit, "typo")
    # Look-alike token inside a longer label: "paypa1-security", "rnicrosoft-login".
    tokens = label_tokens(unconfuse(label))
    if len(tokens) > 1:
        for token in tokens:
            if len(token) < 4:
                continue
            token_skeleton = skeleton(token)
            for brand in BRANDS:
                for legit in brand.domains:
                    legit_label = domain_label(legit)
                    if len(legit_label) < 5 or token == legit_label:
                        continue  # exact brand token is handled by brand_token_in_domain()
                    if token_skeleton == skeleton(legit_label):
                        return Lookalike(brand, legit, "homoglyph")
    return None


def brand_token_in_domain(domain: str) -> Brand | None:
    """Brand keyword used as a token of a non-brand domain (``paypal-secure-login.com``)."""
    reg = registrable_domain(domain)
    if not reg or is_known_brand_domain(reg):
        return None
    return _match_tokens(label_tokens(unconfuse(decode_idn(domain_label(reg)))))


def brand_in_subdomain(host: str) -> Brand | None:
    """Brand keyword in the subdomain part of a non-brand host (``paypal.com.verify.example``)."""
    reg = registrable_domain(host)
    if not reg or is_known_brand_domain(reg) or host == reg:
        return None
    sub = host[: -len(reg)].strip(".")
    return _match_tokens(label_tokens(unconfuse(decode_idn(sub))))


def _match_tokens(tokens: list[str]) -> Brand | None:
    for brand in BRANDS:
        for keyword in brand.keywords:
            kw = keyword.replace(" ", "")
            if not kw.isalnum():
                continue
            for token in tokens:
                if token == kw:
                    return brand
                if len(kw) >= 6 and (token.startswith(kw) or token.endswith(kw)):
                    return brand
    return None
