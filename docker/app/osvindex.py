"""Build and search a compact advisory file from the OSV cache."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.catalog import osv_label, version_match_keys


def advisories_path(data_dir: Path) -> Path:
    drive = data_dir / "osv-advisories.json"
    fallback = data_dir / "advisories.json"
    if drive.is_file() or not fallback.is_file():
        return drive
    return fallback


def severity_index_path(data_dir: Path) -> Path:
    return data_dir / "osv-severity-index.json"


def read_advisories(data_dir: Path) -> dict[str, Any] | None:
    path = advisories_path(data_dir)
    if not path.is_file():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(doc, dict):
        return None
    return doc


def _fixed_versions(affected: dict[str, Any]) -> list[str]:
    found: list[str] = []
    db = affected.get("database_specific")
    if isinstance(db, dict):
        lightwell = db.get("lightwell")
        if isinstance(lightwell, dict) and lightwell.get("remediated_version"):
            found.append(str(lightwell["remediated_version"]))
    for version in affected.get("versions") or []:
        if isinstance(version, str) and version not in found:
            found.append(version)
    return found


def compact_record(record: dict[str, Any]) -> dict[str, Any]:
    from lightwell_osv_advisories import cvss_base_score

    score = cvss_base_score(record)
    packages = []
    for affected in record.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") if isinstance(affected.get("package"), dict) else {}
        name = str(pkg.get("name") or "")
        if not name:
            continue
        packages.append(
            {
                "name": name,
                "ecosystem": str(pkg.get("ecosystem") or ""),
                "base": "",
                "fixed": _fixed_versions(affected),
            }
        )
    refs = []
    for ref in record.get("references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            refs.append(str(ref["url"]))
    aliases = [str(item) for item in (record.get("aliases") or []) if item]
    cves = [item for item in aliases if item.upper().startswith("CVE-")]
    upstream = record.get("upstream")
    if isinstance(upstream, list):
        for item in upstream:
            text = str(item)
            if text.upper().startswith("CVE-") and text not in cves:
                cves.append(text)
    published = str(record.get("published") or "")[:10]
    return {
        "id": str(record.get("id") or ""),
        "summary": str(record.get("summary") or ""),
        "details": str(record.get("details") or ""),
        "published": published,
        "score": score if isinstance(score, float) else None,
        "severity": osv_label(score or 0),
        "cves": cves,
        "aliases": aliases,
        "refs": refs,
        "packages": packages,
    }


def build_index(data_dir: Path, cache_dir: Path) -> int:
    from lightwell_osv_advisories import iter_cached_records, selected_bases

    bases = selected_bases("all", "all")
    rows = []
    seen: set[str] = set()
    for record in iter_cached_records(cache_dir, bases):
        if not isinstance(record, dict):
            continue
        compact = compact_record(record)
        if not compact["id"] or compact["id"] in seen:
            continue
        seen.add(compact["id"])
        rows.append(compact)
    doc = {"updated_at": _newest_mtime(cache_dir), "advisories": rows}
    advisories_path(data_dir).write_text(json.dumps(doc), encoding="utf-8")
    return len(rows)


def _newest_mtime(cache_dir: Path) -> str:
    latest = 0.0
    if cache_dir.is_dir():
        for path in cache_dir.rglob("*.json"):
            latest = max(latest, path.stat().st_mtime)
    if not latest:
        return ""
    from datetime import datetime
    from zoneinfo import ZoneInfo

    return datetime.fromtimestamp(latest, ZoneInfo("Asia/Singapore")).isoformat(timespec="seconds")


def _hit(row: dict[str, Any], query: str, kind: str) -> bool:
    def has(values: list[Any], exact: bool = False) -> bool:
        for item in values or []:
            text = str(item or "").lower()
            if exact and text == query:
                return True
            if not exact and query in text:
                return True
        return False

    if kind == "cve":
        return has(row.get("cves") or [])
    if kind == "alias":
        return has(row.get("aliases") or [])
    if kind == "id":
        return query in str(row.get("id") or "").lower()
    if kind == "release":
        for pkg in row.get("packages") or []:
            if has(pkg.get("fixed") or []):
                return True
        return False
    if query in str(row.get("id") or "").lower():
        return True
    if query in str(row.get("summary") or "").lower():
        return True
    if has(row.get("cves") or []) or has(row.get("aliases") or []):
        return True
    for pkg in row.get("packages") or []:
        name = str(pkg.get("name") or "").lower()
        if query in name:
            return True
        colon = name.rfind(":")
        if colon != -1 and query in name[colon + 1 :]:
            return True
    return False


def lookup(data_dir: Path, query: str, min_score: Any) -> dict[str, Any]:
    doc = read_advisories(data_dir)
    if not doc:
        return {"ok": True, "status": "missing", "updated_at": "", "total": 0, "data": []}
    q = str(query or "").strip().lower()
    try:
        minimum = float(min_score) if min_score not in ("", None) else None
    except (TypeError, ValueError):
        minimum = None
    if q.startswith("cve-") and len(q) > 8 and q[4:8].isdigit():
        kind = "cve"
    elif q.startswith("ghsa-"):
        kind = "alias"
    elif q.startswith("rhlw-20"):
        kind = "id"
    elif "rhlw" in q:
        kind = "release"
    else:
        kind = "text"
    matches = []
    for row in doc.get("advisories") or []:
        score = row.get("score")
        if minimum is not None and not (isinstance(score, (int, float)) and score >= minimum):
            continue
        if q and not _hit(row, q, kind):
            continue
        matches.append(row)
    matches.sort(key=lambda row: str(row.get("published") or ""), reverse=True)
    matches.sort(key=lambda row: -(float(row.get("score") or 0)))
    return {
        "ok": True,
        "status": "ready",
        "updated_at": doc.get("updated_at") or "",
        "total": len(matches),
        "data": matches[:80],
    }


def _read_severity_pkgs(data_dir: Path) -> dict[str, Any] | None:
    path = severity_index_path(data_dir)
    if not path.is_file():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(doc, dict):
        return None
    pkgs = doc.get("pkgs") or doc.get("draft") or {}
    return pkgs if isinstance(pkgs, dict) and pkgs else None


def _resolve_entry(bucket: dict[str, Any], key: str) -> dict[str, Any] | None:
    seen: set[str] = set()
    current = key
    for _ in range(5):
        if not current or current in seen:
            return None
        seen.add(current)
        value = bucket.get(current)
        if isinstance(value, str):
            current = value
            continue
        if isinstance(value, dict) and isinstance(value.get("s"), (int, float)):
            return value
        return None
    return None


def _apply_severity_index(pkgs: dict[str, Any], rows: list[dict[str, Any]], package_name: str) -> str:
    names: list[str] = []

    def add(value: Any) -> None:
        text = str(value or "").strip().lower()
        if text and text not in names:
            names.append(text)

    add(package_name)
    for row in rows:
        add(row.get("name"))
        if row.get("group") and row.get("name"):
            add(f"{row.get('group')}:{row.get('name')}")
    buckets = [pkgs[name] for name in names if isinstance(pkgs.get(name), dict)]
    if not buckets:
        return "ready"
    for row in rows:
        found: dict[int, dict[str, Any]] = {}
        for key in version_match_keys(row):
            for bucket in buckets:
                hit = _resolve_entry(bucket, key)
                if not hit:
                    continue
                previous = found.get(id(hit))
                if previous is None or float(hit.get("s") or 0) > float(previous.get("s") or 0):
                    found[id(hit)] = hit
        if not found:
            continue
        best = max(found.values(), key=lambda item: float(item.get("s") or 0))
        score = float(best.get("s") or 0)
        row["severity"] = osv_label(score)
        row["severity_score"] = score or None
        row["cve_count"] = sum(int(item.get("n") or 1) for item in found.values())
    return "ready"


def apply_severity(data_dir: Path, rows: list[dict[str, Any]], package_name: str) -> str:
    pkgs = _read_severity_pkgs(data_dir)
    if pkgs is not None:
        return _apply_severity_index(pkgs, rows, package_name)
    doc = read_advisories(data_dir)
    if not doc:
        return "missing"
    needle = str(package_name or "").strip().lower()
    related = []
    for advisory in doc.get("advisories") or []:
        for pkg in advisory.get("packages") or []:
            name = str(pkg.get("name") or "").lower()
            short = name.rsplit(":", 1)[-1]
            if needle and needle not in (name, short) and needle not in name:
                continue
            related.append((advisory, pkg))
    if not related:
        return "ready"
    any_hit = False
    for row in rows:
        keys = version_match_keys(row)
        best = None
        count = 0
        seen: set[str] = set()
        for advisory, pkg in related:
            fixed = [str(item or "").strip().lower() for item in pkg.get("fixed") or []]
            if not any(item in keys for item in fixed):
                continue
            adv_id = str(advisory.get("id") or "")
            if adv_id in seen:
                continue
            seen.add(adv_id)
            count += 1
            score = advisory.get("score") or 0
            if best is None or score > (best.get("score") or 0):
                best = advisory
        if not best:
            continue
        any_hit = True
        score = float(best.get("score") or 0)
        row["severity"] = best.get("severity") or osv_label(score)
        row["severity_score"] = score or None
        row["cve_count"] = count
    return "ready" if any_hit or doc.get("advisories") else "missing"
