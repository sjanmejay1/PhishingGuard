"""Write synthetic sample emails to ../samples for trying out the UI or CLI.

    cd backend
    python -m tests.make_samples            # text-only samples
    python -m tests.make_samples --all      # also attachment-based samples

All samples are inert (no real malware). Attachment-based samples imitate malware *traits*
(e.g. HTML-smuggling script patterns), so some antivirus products may still flag them
heuristically — that is why they are only written with --all.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

from .helpers import bec_email, forwarded_report_email, homograph_email, html_smuggling_email, malware_attachment_email

ROOT = Path(__file__).resolve().parents[2] / "samples"
FIXTURES = Path(__file__).parent / "samples"


def main() -> None:
    ROOT.mkdir(exist_ok=True)
    shutil.copy(FIXTURES / "phish_credential_lookalike.eml", ROOT / "01_credential_phish_lookalike.eml")
    shutil.copy(FIXTURES / "legit_newsletter.eml", ROOT / "02_legit_newsletter.eml")
    (ROOT / "03_bec_wire_fraud.eml").write_bytes(bec_email())
    (ROOT / "04_homograph_safelinks.eml").write_bytes(homograph_email())
    inner = (FIXTURES / "phish_credential_lookalike.eml").read_bytes()
    (ROOT / "05_forwarded_phish_report.eml").write_bytes(forwarded_report_email(inner))
    if "--all" in sys.argv:
        (ROOT / "06_malicious_attachments.eml").write_bytes(malware_attachment_email())
        (ROOT / "07_html_smuggling.eml").write_bytes(html_smuggling_email())
    for path in sorted(ROOT.glob("*.eml")):
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
