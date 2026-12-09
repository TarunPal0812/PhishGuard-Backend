import hashlib
import re
from dataclasses import asdict, dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from typing import Any
from urllib.parse import urlparse

from bs4 import BeautifulSoup

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass
class ParsedEmail:
    subject: str
    from_addr: str
    from_domain: str
    reply_to: str | None
    return_path: str | None
    spf: str
    dkim: str
    dmarc: str
    display_name_mismatch: bool
    reply_to_mismatch: bool
    body_text: str
    urls: list[str] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize parsed email fields to a plain dict."""
        return asdict(self)

    @property
    def domains(self) -> set[str]:
        """Return unique hostnames extracted from email URLs."""
        return {h.lower() for u in self.urls if (h := urlparse(u).hostname)}

    @property
    def hashes(self) -> set[str]:
        """Return unique SHA-256 hashes of email attachments."""
        return {a.sha256 for a in self.attachments}


def _auth_result(header: str, mech: str) -> str:
    m = re.search(rf"\b{mech}=(\w+)", header, re.I)
    return m.group(1).lower() if m else "none"


def parse_eml(raw: bytes) -> ParsedEmail:
    """Parse raw .eml bytes into deterministic security signals, URLs, and attachments."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    name, addr = parseaddr(str(msg.get("From", "")))
    domain = addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""
    auth = " ".join(str(h) for h in msg.get_all("Authentication-Results", []))
    reply_to = parseaddr(str(msg.get("Reply-To", "")))[1] or None
    return_path = parseaddr(str(msg.get("Return-Path", "")))[1] or None

    text_parts: list[str] = []
    urls: set[str] = set()
    attachments: list[Attachment] = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        filename = part.get_filename()
        raw_payload = part.get_payload(decode=True)
        payload = raw_payload if isinstance(raw_payload, bytes) else b""
        if filename:
            attachments.append(
                Attachment(filename, ctype, len(payload), hashlib.sha256(payload).hexdigest())
            )
        elif ctype == "text/plain":
            text_parts.append(payload.decode(part.get_content_charset() or "utf-8", "replace"))
        elif ctype == "text/html":
            html = payload.decode(part.get_content_charset() or "utf-8", "replace")
            soup = BeautifulSoup(html, "html.parser")
            for a in soup.find_all("a", href=True):
                urls.add(str(a["href"]))
            text_parts.append(soup.get_text(" ", strip=True))

    body = "\n".join(text_parts)
    urls.update(URL_RE.findall(body))
    clean_urls = sorted(u for u in urls if u.lower().startswith(("http://", "https://")))

    return ParsedEmail(
        subject=str(msg.get("Subject", "")),
        from_addr=addr,
        from_domain=domain,
        reply_to=reply_to,
        return_path=return_path,
        spf=_auth_result(auth, "spf"),
        dkim=_auth_result(auth, "dkim"),
        dmarc=_auth_result(auth, "dmarc"),
        display_name_mismatch=bool(name and "@" in name and name.lower() != addr.lower()),
        reply_to_mismatch=bool(
            reply_to and domain and reply_to.rsplit("@", 1)[-1].lower() != domain
        ),
        body_text=body,
        urls=clean_urls[:50],
        attachments=attachments[:20],
    )
