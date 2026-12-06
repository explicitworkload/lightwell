"""Proxy packages.redhat.com so the browser never sees the registry token."""

from __future__ import annotations

import os
import re
from urllib.parse import urljoin

import urllib.error
import urllib.request

ORIGIN = "https://packages.redhat.com"
PREFIXES = (
    ORIGIN + "/lightwell/",
    ORIGIN + "/api/pulp-content/lightwell/",
)


def basic_header() -> str:
    user = (os.environ.get("LW_USER") or "").strip()
    token = (os.environ.get("LW_TOKEN") or "").strip()
    if not user or not token:
        raise RuntimeError("Set LW_USER and LW_TOKEN for the registry proxy.")
    import base64

    raw = base64.b64encode(f"{user}:{token}".encode("utf-8")).decode("ascii")
    return "Basic " + raw


def allowed(url: str) -> bool:
    target = url.split("#", 1)[0]
    if "@" in target or ".." in target:
        return False
    return any(target.startswith(prefix) for prefix in PREFIXES)


def resolve(path: str, full: str = "") -> str:
    if full and allowed(full):
        return full.split("#", 1)[0]
    cleaned = str(path or "").strip().lstrip("/")
    if not cleaned or ".." in cleaned or "@" in cleaned:
        return ""
    if not (
        cleaned.startswith("lightwell/") or cleaned.startswith("api/pulp-content/lightwell/")
    ):
        return ""
    target = ORIGIN + "/" + cleaned
    return target if allowed(target) else ""


def _proxy_href(target: str) -> str:
    if target.startswith(ORIGIN + "/"):
        path = target[len(ORIGIN) + 1 :]
        from urllib.parse import quote

        return "/registry?path=" + quote(path, safe="")
    return "/browser"


def rewrite_html(html: str, base_url: str) -> str:
    def replace(match: re.Match[str]) -> str:
        quote = match.group(1)
        href = match.group(2).strip()
        if not href or href.startswith("#") or href.lower().startswith(("mailto:", "javascript:")):
            return match.group(0)
        absolute = urljoin(base_url if base_url.endswith("/") else base_url + "/", href)
        absolute = absolute.split("#", 1)[0]
        if allowed(absolute):
            return f"href={quote}{_proxy_href(absolute)}{quote}"
        return match.group(0)

    return re.sub(r"href\s*=\s*([\"'])([^\"']*)\1", replace, html, flags=re.I)


def fetch(target: str) -> tuple[int, str, bytes]:
    request = urllib.request.Request(
        target,
        headers={
            "Authorization": basic_header(),
            "Accept": "text/html,application/xhtml+xml,application/json,*/*",
            "User-Agent": "lightwell-registry-proxy/1.0",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            content_type = response.headers.get("Content-Type", "")
            return response.status, content_type, response.read()
    except urllib.error.HTTPError as exc:
        body = exc.read()
        return exc.code, exc.headers.get("Content-Type", ""), body
