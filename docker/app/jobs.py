"""Snapshot and advisory-index jobs. The scheduler and the dashboard both call these."""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from app.catalog import api_get, meta_count
from app.osvindex import build_index
from app.store import append_rows, compact_workbook

SGT = ZoneInfo("Asia/Singapore")
ECOSYSTEMS = ("maven", "python", "npm")
LEVELS = ("validated", "remediated")


def data_dir() -> Path:
    return Path(os.environ.get("DATA_DIR") or "/data")


def compact_snapshots(*, zone: ZoneInfo | None = None) -> dict[str, int]:
    """Keep only the latest snapshot of each calendar day in the workbook."""
    name = (os.environ.get("SCHEDULE_TZ") or "").strip() or "Asia/Singapore"
    active = zone or ZoneInfo(name)
    return compact_workbook(data_dir(), zone=active)


def take_snapshot() -> list[dict]:
    stamp = datetime.now(SGT).strftime("%Y-%m-%dT%H:%M:%S+08:00")
    rows = []
    for ecosystem in ECOSYSTEMS:
        for level in LEVELS:
            params = {
                "ecosystem": ecosystem,
                "security_level": level,
                "limit": 1,
                "offset": 0,
            }
            packages = api_get("/lightwell/packages", params)
            versions = api_get("/lightwell/package_versions", params)
            rows.append(
                {
                    "snapshot_at": stamp,
                    "ecosystem": ecosystem,
                    "security_level": level,
                    "packages": meta_count(packages),
                    "versions": meta_count(versions),
                }
            )
    append_rows(data_dir(), rows)
    return rows


def sync_advisories(*, force: bool = False) -> str:
    from lightwell_osv_advisories import selected_bases, sync_registry

    user = (os.environ.get("LW_USER") or "").strip()
    token = (os.environ.get("LW_TOKEN") or "").strip()
    if not user or not token:
        raise RuntimeError("Set LW_USER and LW_TOKEN before syncing advisories.")
    cache = data_dir() / "osv-cache"
    cache.mkdir(parents=True, exist_ok=True)
    downloaded = sync_registry(
        cache,
        (user, token),
        selected_bases("all", "all"),
        force=force,
    )
    count = build_index(data_dir(), cache)
    return f"Downloaded {downloaded} new advisory file(s). Index has {count} advisories."


if __name__ == "__main__":
    import sys

    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "snapshot":
        print(f"wrote {len(take_snapshot())} rows")
    elif command == "osv":
        print(sync_advisories(force="--force" in sys.argv))
    elif command == "compact":
        stats = compact_snapshots()
        print(
            "compacted workbook: "
            f"{stats['before_rows']} → {stats['after_rows']} rows "
            f"(removed {stats['removed_rows']}, {stats['days']} day(s))"
        )
    else:
        raise SystemExit("usage: python -m app.jobs snapshot|osv|compact [--force]")
