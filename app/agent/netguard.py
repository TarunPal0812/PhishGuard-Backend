import ipaddress
import socket
from typing import Any
from urllib.parse import urlparse

import httpx


class UnsafeURL(Exception):
    """Raised when a URL fails SSRF validation."""


def assert_public_url(url: str) -> None:
    """Validate that a URL uses http(s) and resolves only to public global IP addresses."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise UnsafeURL("Only http(s) URLs are allowed")
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise UnsafeURL(f"DNS resolution failed: {e}") from e
    if not infos:
        raise UnsafeURL("DNS resolution returned no addresses")
    for info in infos:
        ip_str = str(info[4][0])
        ip = ipaddress.ip_address(ip_str)
        if not ip.is_global:
            raise UnsafeURL(f"Blocked non-public address {ip}")


async def trace_redirects(url: str, max_hops: int = 8) -> dict[str, Any]:
    """Follow redirects manually, validating every hop. Never reads response bodies."""
    chain: list[dict[str, Any]] = []
    current = url
    async with httpx.AsyncClient(follow_redirects=False, timeout=6.0) as client:
        for _ in range(max_hops):
            try:
                assert_public_url(current)
                r = await client.head(current, headers={"User-Agent": "PhishGuard/1.0"})
            except (UnsafeURL, httpx.HTTPError) as e:
                chain.append({"url": current, "error": str(e)[:200]})
                break
            chain.append({"url": current, "status": r.status_code})
            loc = r.headers.get("location")
            if r.is_redirect and loc:
                current = str(httpx.URL(current).join(loc))
            else:
                break
    return {"hops": chain, "final_url": current, "hop_count": len(chain)}
