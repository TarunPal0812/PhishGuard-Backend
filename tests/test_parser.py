from app.services.email_parser import parse_eml

EML = b"""From: "PayPal Support" <alerts@paypa1-secure.xyz>
Reply-To: attacker@gmail.com
Subject: Urgent: verify your account
Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail
Content-Type: text/plain

Click https://bit.ly/abc123 now or your account will be closed.
"""

HTML_AND_ATTACHMENT_EML = b"""From: "alerts@microsoft.com" <phish@evil-domain.top>
Subject: Security Alert
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/html; charset="utf-8"

<html><body><a href="https://evil-domain.top/login">Sign in</a></body></html>
--b1
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="invoice.pdf"

dummy-pdf-bytes
--b1--
"""


def test_parses_signals() -> None:
    p = parse_eml(EML)
    assert p.from_domain == "paypa1-secure.xyz"
    assert (p.spf, p.dkim, p.dmarc) == ("fail", "none", "fail")
    assert p.reply_to_mismatch
    assert p.urls == ["https://bit.ly/abc123"]


def test_parses_html_links_display_mismatch_and_attachments() -> None:
    p = parse_eml(HTML_AND_ATTACHMENT_EML)
    assert p.display_name_mismatch is True
    assert "https://evil-domain.top/login" in p.urls
    assert len(p.attachments) == 1
    assert p.attachments[0].filename == "invoice.pdf"
    assert len(p.hashes) == 1
