"""Content-sources catalog calls used by the browser, recent, and match pages."""

from __future__ import annotations

import os
import re
import time
from functools import cmp_to_key
from typing import Any

import lightwell_catalog_api as lw

_TOKEN: dict[str, Any] = {"value": "", "exp": 0.0}


def _raise_exit(exc: SystemExit) -> None:
    message = exc.args[0] if exc.args else exc
    raise RuntimeError(str(message)) from exc


def get_token() -> str:
    now = time.time()
    if _TOKEN["value"] and now < float(_TOKEN["exp"]) - 30:
        return str(_TOKEN["value"])
    client_id = (os.environ.get("RH_CLIENT_ID") or os.environ.get("CLIENT_ID") or "").strip()
    client_secret = (
        os.environ.get("RH_CLIENT_SECRET") or os.environ.get("CLIENT_SECRET") or ""
    ).strip()
    try:
        if client_id and client_secret:
            token, expires = lw.request_sso_token(client_id, client_secret, "api.console")
        else:
            offline = lw.env_offline_token()
            if not offline:
                raise RuntimeError(
                    "Set RH_CLIENT_ID and RH_CLIENT_SECRET, or OFFLINE_TOKEN, for the catalog API."
                )
            token, expires = lw.request_offline_access_token(offline)
    except SystemExit as exc:
        _raise_exit(exc)
    _TOKEN["value"] = token
    _TOKEN["exp"] = now + max(int(expires or 0), 60)
    return token


def api_get(path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    try:
        return lw.api_get(path, get_token(), params or {})
    except SystemExit as exc:
        _raise_exit(exc)
        raise AssertionError("unreachable")


def meta_count(payload: dict[str, Any]) -> int:
    meta = payload.get("meta") if isinstance(payload, dict) else None
    if isinstance(meta, dict) and isinstance(meta.get("count"), int):
        return meta["count"]
    return 0


def _segments(value: Any) -> list[str]:
    text = re.sub(r"^v", "", str(value or ""), flags=re.I)
    parts = [part for part in re.split(r"[^0-9A-Za-z]+", text) if part != ""]
    return parts or ["0"]


def cmp_version_desc(left: Any, right: Any) -> int:
    pa = _segments(left)
    pb = _segments(right)
    for index in range(max(len(pa), len(pb))):
        sa = pa[index] if index < len(pa) else "0"
        sb = pb[index] if index < len(pb) else "0"
        na = int(sa) if sa.isdigit() else None
        nb = int(sb) if sb.isdigit() else None
        if na is not None and nb is not None:
            if na != nb:
                return nb - na
            continue
        if (na is None) != (nb is None):
            return -1 if na is not None else 1
        order = sb.lower() < sa.lower()
        if sb.lower() != sa.lower():
            return -1 if order else 1
    return 0


def _stamp_ms(value: Any) -> float:
    text = str(value or "")
    try:
        parsed = time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return 0
    return time.mktime(parsed)


def sort_versions(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    def compare(left: dict[str, Any], right: dict[str, Any]) -> int:
        by_version = cmp_version_desc(left.get("version"), right.get("version"))
        if by_version:
            return by_version
        by_release = cmp_version_desc(left.get("release"), right.get("release"))
        if by_release:
            return by_release
        return int(_stamp_ms(right.get("created_at")) - _stamp_ms(left.get("created_at")))

    return sorted(rows, key=cmp_to_key(compare))


def sort_packages(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    def compare(left: dict[str, Any], right: dict[str, Any]) -> int:
        delta = _stamp_ms(right.get("last_publication")) - _stamp_ms(left.get("last_publication"))
        if delta:
            return 1 if delta > 0 else -1
        return cmp_version_desc(
            (left.get("versions") or [""])[0],
            (right.get("versions") or [""])[0],
        )

    return sorted(rows, key=cmp_to_key(compare))


def registry_browse_url(pkg: dict[str, Any]) -> str:
    ecosystem = str(pkg.get("ecosystem") or "").lower()
    repo = str(pkg.get("repository") or "")
    level = "validated"
    if "remediated" in repo:
        level = "remediated"
    elif "predisclosure" in repo:
        level = "predisclosure"
    elif pkg.get("security_level"):
        level = str(pkg["security_level"])
    name = str(pkg.get("name") or "")
    group = str(pkg.get("group") or "")
    if ecosystem == "maven":
        base = f"https://packages.redhat.com/lightwell/java/{level}/"
        if group and name:
            return base + group.replace(".", "/") + "/" + name + "/"
        return base
    if ecosystem == "python":
        from urllib.parse import quote

        return f"https://packages.redhat.com/lightwell/python/{level}/simple/{quote(name)}/"
    if ecosystem == "npm":
        from urllib.parse import quote

        return f"https://packages.redhat.com/lightwell/javascript/{level}/{quote(name)}"
    return "https://packages.redhat.com/lightwell/"


def enrich_package(row: dict[str, Any]) -> dict[str, Any]:
    releases = sort_versions(
        [
            {
                "version": item.get("version") or "",
                "release": item.get("release") or "",
                "created_at": item.get("created_at") or "",
            }
            for item in (row.get("latest_releases") or [])
            if isinstance(item, dict)
        ]
    )
    if releases:
        versions = []
        for item in releases:
            version = item["version"]
            if version and version not in versions:
                versions.append(version)
    else:
        versions = sort_versions([{"version": v} for v in (row.get("versions") or [])])
        versions = [item["version"] for item in versions if item.get("version")]
    return {
        "name": row.get("name") or "",
        "group": row.get("group") or "",
        "ecosystem": row.get("ecosystem") or "",
        "repository": row.get("repository") or "",
        "repository_uuid": row.get("repository_uuid") or "",
        "versions": versions,
        "latest_releases": releases,
        "last_publication": row.get("last_publication") or "",
        "registry_url": registry_browse_url(row),
    }


def enrich_version(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": row.get("name") or "",
        "group": row.get("group") or "",
        "version": row.get("version") or "",
        "release": row.get("release") or "",
        "ecosystem": row.get("ecosystem") or "",
        "repository": row.get("repository") or "",
        "coordinates": row.get("coordinates") or "",
        "purl": row.get("purl") or "",
        "created_at": row.get("created_at") or "",
        "registry_url": registry_browse_url(row),
    }


def split_package_query(raw: str) -> dict[str, str] | None:
    text = str(raw or "").strip()
    colon = text.find(":")
    if colon <= 0 or colon >= len(text) - 1:
        return None
    group = text[:colon].strip()
    artifact = text[colon + 1 :].split(":")[0].strip()
    if not group or not artifact or "/" in group:
        return None
    return {"group": group, "artifact": artifact}


def split_search_terms(raw: str) -> list[str]:
    text = str(raw or "").strip()
    if not text:
        return []
    if "," not in text:
        return [text]
    seen: set[str] = set()
    out: list[str] = []
    for part in text.split(","):
        term = part.strip()
        key = term.lower()
        if not term or key in seen:
            continue
        seen.add(key)
        out.append(term)
    return out[:12]


def _row_key(row: dict[str, Any]) -> str:
    return "|".join(
        str(row.get(field) or "")
        for field in ("ecosystem", "repository", "group", "name")
    ).lower()


def filter_coord(rows: list[dict[str, Any]], coord: dict[str, str] | None) -> list[dict[str, Any]]:
    if not coord:
        return rows
    group = coord["group"].lower()
    artifact = coord["artifact"].lower()
    return [
        row
        for row in rows
        if str(row.get("group") or "").lower() == group
        and artifact in str(row.get("name") or "").lower()
    ]


def search_params(opts: dict[str, Any], term: str, limit: int, offset: int) -> tuple[dict[str, Any], dict[str, str] | None]:
    params: dict[str, Any] = {"limit": str(limit), "offset": str(offset)}
    if opts.get("ecosystem"):
        params["ecosystem"] = opts["ecosystem"]
    if opts.get("security_level"):
        params["security_level"] = opts["security_level"]
    if opts.get("repository"):
        params["repository"] = opts["repository"]
    coord = split_package_query(term)
    if coord:
        params["name"] = coord["artifact"]
        params["search"] = coord["group"]
    elif term:
        params["search"] = term
    if opts.get("name"):
        params["name"] = opts["name"]
    if not term:
        params["sort_by"] = "last_publication:desc"
    return params, coord


def catalog_search(opts: dict[str, Any]) -> dict[str, Any]:
    terms = split_search_terms(str(opts.get("search") or ""))
    page_limit = min(100, max(1, int(opts.get("limit") or 25)))
    page_offset = max(0, int(opts.get("offset") or 0))
    if len(terms) > 1:
        return _search_many(opts, terms, page_limit, page_offset)
    term = terms[0] if terms else ""
    params, coord = search_params(opts, term, page_limit, page_offset)
    payload = api_get("/lightwell/packages", params)
    data = filter_coord([enrich_package(row) for row in payload.get("data") or []], coord)
    data = sort_packages(data)
    meta = dict(payload.get("meta") or {})
    if coord:
        meta = {"count": len(data), "limit": meta.get("limit"), "offset": meta.get("offset")}
    return {"ok": True, "meta": meta, "data": data}


def _search_many(opts: dict[str, Any], terms: list[str], page_limit: int, page_offset: int) -> dict[str, Any]:
    merged: list[dict[str, Any]] = []
    seen: set[str] = set()
    partial = False
    for term in terms:
        params, coord = search_params(opts, term, 40, 0)
        payload = api_get("/lightwell/packages", params)
        rows = filter_coord([enrich_package(row) for row in payload.get("data") or []], coord)
        api_count = meta_count(payload)
        if not coord and api_count > len(rows):
            partial = True
        for row in rows:
            key = _row_key(row)
            if key in seen:
                continue
            seen.add(key)
            merged.append(row)
    merged = sort_packages(merged)
    return {
        "ok": True,
        "meta": {"count": len(merged), "partial": partial, "terms": len(terms)},
        "data": merged[page_offset : page_offset + page_limit],
    }


def catalog_recent(opts: dict[str, Any]) -> dict[str, Any]:
    max_total = 300
    offset = max(0, int(opts.get("offset") or 0))
    page_size = min(100, max(1, int(opts.get("limit") or 50)))
    if offset >= max_total:
        return {"ok": True, "meta": {"count": max_total}, "data": [], "capped_at": max_total}
    page_size = min(page_size, max_total - offset)
    params: dict[str, Any] = {
        "limit": str(page_size),
        "offset": str(offset),
        "sort_by": "last_publication:desc",
    }
    if opts.get("ecosystem"):
        params["ecosystem"] = opts["ecosystem"]
    if opts.get("security_level"):
        params["security_level"] = opts["security_level"]
    payload = api_get("/lightwell/packages", params)
    data = [enrich_package(row) for row in payload.get("data") or []]
    api_count = meta_count(payload) or len(data)
    return {
        "ok": True,
        "meta": {"count": min(api_count, max_total), "api_count": api_count},
        "data": data,
        "capped_at": max_total,
    }


def version_match_keys(row: dict[str, Any]) -> set[str]:
    version = str(row.get("version") or "").strip().lower()
    release = str(row.get("release") or "").strip().lower()
    keys = set()
    if version:
        keys.add(version)
    if version and release:
        keys.update({version + "+" + release, version + "." + release, version + "-" + release})
    purl = str(row.get("purl") or "")
    at = purl.rfind("@")
    if at != -1 and at < len(purl) - 1:
        qual = purl[at + 1 :].split("?")[0].split("#")[0].strip().lower()
        if qual:
            keys.add(qual)
    return keys


def _severity_rank(severity: str) -> int:
    return {"critical": 4, "important": 3, "moderate": 2, "low": 1}.get(severity.lower(), 0)


def _advisory_hits(adv: dict[str, Any], keys: set[str]) -> bool:
    if str(adv.get("package_version") or "").strip().lower() in keys:
        return True
    for fixed in adv.get("fixed_versions") or []:
        if str(fixed or "").strip().lower() in keys:
            return True
    return False


def fetch_advisories(package_name: str) -> list[dict[str, Any]]:
    name = str(package_name or "").strip()
    if not name:
        return []
    found: list[dict[str, Any]] = []
    offset = 0
    for _ in range(3):
        if len(found) >= 300:
            break
        payload = api_get(
            "/lightwell/advisories",
            {"package_name": name, "limit": "100", "offset": str(offset)},
        )
        rows = payload.get("data") or []
        found.extend(rows)
        total = meta_count(payload)
        offset += len(rows)
        if not rows or len(rows) < 100 or (total and offset >= total):
            break
    return found


def osv_label(score: float) -> str:
    if score >= 9:
        return "critical"
    if score >= 7:
        return "important"
    if score >= 4:
        return "moderate"
    if score > 0:
        return "low"
    return ""


def attach_version_severity(rows: list[dict[str, Any]], advisories: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for row in rows:
        keys = version_match_keys(row)
        best = None
        count = 0
        for adv in advisories:
            if not _advisory_hits(adv, keys):
                continue
            count += 1
            if best is None:
                best = adv
                continue
            rank = _severity_rank(str(adv.get("severity") or "")) - _severity_rank(
                str(best.get("severity") or "")
            )
            score = float(adv.get("severity_score") or 0) - float(best.get("severity_score") or 0)
            if rank > 0 or (rank == 0 and score > 0):
                best = adv
        raw_label = str((best or {}).get("severity") or "").lower()
        raw_score = (best or {}).get("severity_score")
        try:
            score_value = float(raw_score) if raw_score is not None else float("nan")
        except (TypeError, ValueError):
            score_value = float("nan")
        if score_value != score_value:
            try:
                score_value = float(raw_label)
            except ValueError:
                score_value = float("nan")
        named = raw_label in {"critical", "important", "moderate", "low"}
        row["severity"] = raw_label if named else osv_label(score_value if score_value == score_value else 0)
        row["severity_score"] = score_value if score_value == score_value and score_value > 0 else None
        row["cve_count"] = count
    return rows


def catalog_versions(opts: dict[str, Any], osv_status: str, apply_index) -> dict[str, Any]:
    params: dict[str, Any] = {
        "limit": str(min(100, max(1, int(opts.get("limit") or 50)))),
        "offset": str(max(0, int(opts.get("offset") or 0))),
    }
    for key in ("ecosystem", "security_level", "name", "repository"):
        if opts.get(key):
            params[key] = opts[key]
    payload = api_get("/lightwell/package_versions", params)
    data = sort_versions([enrich_version(row) for row in payload.get("data") or []])
    status = apply_index(data, opts.get("name") or "")
    if status == "missing":
        advisories = fetch_advisories(str(opts.get("name") or ""))
        data = attach_version_severity(data, advisories)
        status = osv_status if advisories else "missing"
    return {"ok": True, "meta": payload.get("meta") or {}, "data": data, "osv": status}


def catalog_advisories(opts: dict[str, Any]) -> dict[str, Any]:
    params: dict[str, Any] = {
        "limit": str(min(100, max(1, int(opts.get("limit") or 25)))),
        "offset": str(max(0, int(opts.get("offset") or 0))),
    }
    if opts.get("cve_id"):
        params["cve_id"] = str(opts["cve_id"]).strip()
    if opts.get("package_name"):
        params["package_name"] = opts["package_name"]
    if opts.get("severity_min") not in ("", None):
        params["severity_min"] = str(opts["severity_min"])
    if opts.get("repository"):
        params["repository"] = opts["repository"]
    payload = api_get("/lightwell/advisories", params)
    data = []
    for row in payload.get("data") or []:
        data.append(
            {
                "advisory_id": row.get("advisory_id") or "",
                "severity": row.get("severity") or "",
                "severity_score": row.get("severity_score"),
                "summary": row.get("summary") or "",
                "details": row.get("details") or "",
                "package_name": row.get("package_name") or "",
                "package_version": row.get("package_version") or "",
                "repository": row.get("repository") or "",
                "fixed_versions": row.get("fixed_versions") or [],
                "published": row.get("published") or row.get("created_at") or "",
                "reference_urls": row.get("reference_urls") or [],
            }
        )
    return {"ok": True, "meta": payload.get("meta") or {}, "data": data}


def dependency_match(opts: dict[str, Any]) -> dict[str, Any]:
    names = opts.get("names") or []
    if isinstance(names, str):
        names = [line.strip() for line in names.splitlines() if line.strip()]
    names = [str(name).strip() for name in names if str(name).strip()][:15]
    ecosystems = [opts["ecosystem"]] if opts.get("ecosystem") else ["maven", "python", "npm"]
    level = opts.get("security_level") or ""
    results = []
    for raw in names:
        name = raw
        group = ""
        if ":" in name:
            group, name = name.split(":", 1)
            name = name or raw
        try:
            merged = []
            total = 0
            seen: set[str] = set()
            for eco in ecosystems:
                params: dict[str, Any] = {
                    "limit": "5",
                    "offset": "0",
                    "name": name,
                    "ecosystem": eco,
                }
                if level:
                    params["security_level"] = level
                if group:
                    params["search"] = group
                payload = api_get("/lightwell/packages", params)
                total += meta_count(payload)
                for row in (enrich_package(item) for item in payload.get("data") or []):
                    key = _row_key(row)
                    if key not in seen:
                        seen.add(key)
                        merged.append(row)
            exact = [row for row in merged if str(row.get("name") or "").lower() == name.lower()]
            results.append(
                {
                    "query": raw,
                    "ok": True,
                    "count": total or len(merged),
                    "matches": (exact or merged)[:5],
                }
            )
        except RuntimeError as exc:
            results.append({"query": raw, "ok": False, "error": str(exc), "matches": []})
    return {"ok": True, "results": results}
