import base64
import re
from datetime import UTC, datetime
from typing import Any

import httpx

from app.agent.netguard import trace_redirects
from app.config import get_settings
from app.services.email_parser import ParsedEmail

HASH_RE = re.compile(r"^[a-f0-9]{64}$")

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "check_url_reputation",
            "description": (
                "Look up a URL from the email in VirusTotal. Returns engine detection counts."
            ),
            "parameters": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_domain_age",
            "description": "RDAP lookup for a domain from the email. Newly registered domains "
            "(under 30 days) are a strong phishing signal.",
            "parameters": {
                "type": "object",
                "properties": {"domain": {"type": "string"}},
                "required": ["domain"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "trace_redirects",
            "description": "Follow the redirect chain of a URL from the email using HEAD requests "
            "and report the final destination. Does not download page content.",
            "parameters": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "lookup_attachment_hash",
            "description": "Look up an attachment SHA-256 (from the email) in VirusTotal.",
            "parameters": {
                "type": "object",
                "properties": {"sha256": {"type": "string"}},
                "required": ["sha256"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_verdict",
            "description": (
                "Finish the investigation. Call exactly once when you have enough evidence."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "verdict": {"type": "string", "enum": ["safe", "suspicious", "malicious"]},
                    "risk_score": {"type": "integer", "minimum": 0, "maximum": 100},
                    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                    "summary": {"type": "string", "description": "Plain English, 2-4 sentences."},
                    "evidence": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "signal": {"type": "string"},
                                "detail": {"type": "string"},
                                "severity": {
                                    "type": "string",
                                    "enum": ["info", "low", "medium", "high"],
                                },
                            },
                            "required": ["signal", "detail", "severity"],
                        },
                    },
                    "recommended_action": {"type": "string"},
                    "domains_to_block": {"type": "array", "items": {"type": "string"}},
                },
                "required": [
                    "verdict",
                    "risk_score",
                    "confidence",
                    "summary",
                    "evidence",
                    "recommended_action",
                ],
            },
        },
    },
]


class ToolError(Exception):
    """Raised when a tool call fails validation or allowlist checks."""


class ToolRunner:
    """Executes tools, enforcing that arguments come from the parsed email only."""

    def __init__(self, email: ParsedEmail) -> None:
        self.email = email
        self.s = get_settings()
        self.allowed_urls = set(email.urls)
        self.allowed_domains = email.domains | ({email.from_domain} if email.from_domain else set())
        self.allowed_hashes = email.hashes

    async def run(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a tool call after allowlist validation."""
        match name:
            case "check_url_reputation":
                return await self._vt_url(self._url(args))
            case "get_domain_age":
                return await self._domain_age(self._domain(args))
            case "trace_redirects":
                return await trace_redirects(self._url(args))
            case "lookup_attachment_hash":
                return await self._vt_hash(self._hash(args))
            case _:
                raise ToolError(f"Unknown tool {name}")

    # --- argument allowlisting (prompt-injection defense) ---
    def _url(self, a: dict[str, Any]) -> str:
        u = str(a.get("url", ""))
        if u not in self.allowed_urls:
            raise ToolError("URL was not found in the email; refusing.")
        return u

    def _domain(self, a: dict[str, Any]) -> str:
        d = str(a.get("domain", "")).lower().strip(".")
        if not d or d not in self.allowed_domains:
            raise ToolError("Domain was not found in the email; refusing.")
        return d

    def _hash(self, a: dict[str, Any]) -> str:
        h = str(a.get("sha256", "")).lower()
        if not HASH_RE.match(h) or h not in self.allowed_hashes:
            raise ToolError("Hash was not found in the email; refusing.")
        return h

    # --- integrations ---
    async def _vt_get(self, path: str) -> dict[str, Any]:
        if not self.s.virustotal_api_key:
            return {"unavailable": "VirusTotal API key not configured"}
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.get(
                f"https://www.virustotal.com/api/v3/{path}",
                headers={"x-apikey": self.s.virustotal_api_key},
            )
        if r.status_code == 404:
            return {"found": False}
        r.raise_for_status()
        stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
        return {"found": True, "stats": stats}

    async def _vt_url(self, url: str) -> dict[str, Any]:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        return await self._vt_get(f"urls/{url_id}")

    async def _vt_hash(self, sha256: str) -> dict[str, Any]:
        return await self._vt_get(f"files/{sha256}")

    async def _domain_age(self, domain: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as c:
            r = await c.get(f"https://rdap.org/domain/{domain}")
        if r.status_code != 200:
            return {"found": False, "note": f"RDAP returned {r.status_code}"}
        for ev in r.json().get("events", []):
            if ev.get("eventAction") == "registration":
                reg = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                return {
                    "registered": reg.date().isoformat(),
                    "age_days": (datetime.now(UTC) - reg).days,
                }
        return {"found": True, "note": "No registration event"}
