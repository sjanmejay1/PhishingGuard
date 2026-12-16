"""Command-line interface.

    python -m phishanalyzer analyze suspicious.eml [--json] [--offline]
    python -m phishanalyzer feeds update
    python -m phishanalyzer serve [--host 127.0.0.1] [--port 8000]
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from . import __version__
from .config import get_settings

_COLORS = {"safe": "\033[32m", "suspicious": "\033[33m", "likely_phishing": "\033[91m", "malicious": "\033[31;1m"}
_RESET = "\033[0m"


def _configure_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass


def _cmd_analyze(args: argparse.Namespace) -> int:
    from .analysis.parser import EmailParseError
    from .engine import Analyzer
    from .intel.base import build_http_client
    from .intel.manager import IntelManager

    settings = get_settings()
    updates = {}
    if args.offline:
        updates.update(dns_checks=False, intel_online_lookups=False)
    if args.no_dns:
        updates["dns_checks"] = False
    if updates:
        settings = settings.model_copy(update=updates)

    path = Path(args.file)
    if not path.is_file():
        print(f"error: file not found: {path}", file=sys.stderr)
        return 2
    if path.stat().st_size > settings.max_email_bytes:
        print(f"error: file is larger than the {settings.max_email_bytes:,}-byte limit", file=sys.stderr)
        return 2
    raw = path.read_bytes()

    async def run():
        client = build_http_client(settings.intel_timeout_seconds) if settings.intel_online_lookups else None
        intel = IntelManager(settings, client)
        try:
            await intel.start(background_refresh=False)
            return await Analyzer(settings, intel).analyze(raw)
        finally:
            await intel.stop()
            if client is not None:
                await client.aclose()

    try:
        report = asyncio.run(run())
    except EmailParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(report.model_dump_json(indent=2))
        return 0

    color = _COLORS.get(report.verdict.level, "") if sys.stdout.isatty() else ""
    reset = _RESET if color else ""
    print(f"\nSubject : {report.message.subject}")
    print(f"From    : {report.message.from_address.display_name} <{report.message.from_address.address}>")
    print(f"Verdict : {color}{report.verdict.label.upper()}{reset}  (risk score {report.verdict.score}/100)")
    print(f"          {report.verdict.summary}\n")
    auth = report.authentication
    print(f"Auth    : SPF={auth.effective_spf}  DKIM={auth.effective_dkim}  DMARC={auth.effective_dmarc}")
    print(f"Links   : {len(report.urls)}    Attachments: {len(report.attachments)}\n")
    shown = [f for f in report.findings if f.score != 0 or args.verbose]
    if shown:
        print("Findings:")
        for f in shown:
            print(f"  [{f.severity.upper():8}] {f.score:+4d}  {f.title}")
            for ev in f.evidence[:3]:
                print(f"               - {ev}")
    for url in report.urls[:15]:
        if url.risk or url.intel:
            intel = "; ".join(f"{h.provider}: {h.verdict}" for h in url.intel if h.verdict != "unknown")
            print(f"  URL {url.risk:3d}  {url.defanged}  {intel}")
    for att in report.attachments:
        print(f"  ATT {att.risk:3d}  {att.filename}  ({att.detected_type}, {att.size:,} bytes, sha256 {att.sha256[:16]}…)")
    for emb in report.embedded_reports:
        print(f"  Embedded email: '{emb.message.subject}' -> {emb.verdict.label} ({emb.verdict.score}/100)")
    for warning in report.warnings:
        print(f"  note: {warning}")
    return 0 if report.verdict.level == "safe" else 1


def _cmd_feeds(args: argparse.Namespace) -> int:
    from .intel.manager import IntelManager

    settings = get_settings()

    async def run() -> dict[str, str]:
        manager = IntelManager(settings)
        await asyncio.to_thread(manager.feeds.load_from_disk)
        return await manager.refresh_feeds(force=True)

    for name, result in asyncio.run(run()).items():
        print(f"{name}: {result}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .api.app import create_app

    settings = get_settings()
    host = args.host or settings.host
    if host not in ("127.0.0.1", "localhost", "::1") and not settings.api_key_list:
        print("refusing to listen on a non-loopback address without API_KEYS configured", file=sys.stderr)
        return 2
    uvicorn.run(
        create_app(settings),
        host=host,
        port=args.port or settings.port,
        proxy_headers=False,  # X-Forwarded-For is handled by our trusted-proxy logic
        server_header=False,
        log_level=settings.log_level.lower(),
        timeout_keep_alive=5,
        limit_concurrency=100,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    _configure_output()
    from .api.app import quiet_http_client_logs

    quiet_http_client_logs()
    parser = argparse.ArgumentParser(prog="phishanalyzer", description="Phishing email analysis tool")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("analyze", help="analyze an .eml file")
    analyze.add_argument("file")
    analyze.add_argument("--json", action="store_true", help="print the full JSON report")
    analyze.add_argument("--offline", action="store_true", help="no DNS and no online threat-intel lookups")
    analyze.add_argument("--no-dns", action="store_true", help="skip SPF/DKIM/DMARC/DNSBL DNS queries")
    analyze.add_argument("-v", "--verbose", action="store_true", help="also show informational findings")
    analyze.set_defaults(func=_cmd_analyze)

    feeds = sub.add_parser("feeds", help="manage local threat feeds")
    feeds.add_argument("action", choices=["update"])
    feeds.set_defaults(func=_cmd_feeds)

    serve = sub.add_parser("serve", help="run the REST API")
    serve.add_argument("--host", default=None)
    serve.add_argument("--port", type=int, default=None)
    serve.set_defaults(func=_cmd_serve)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
