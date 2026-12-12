"""Run the catalog snapshot and advisory sync on a daily hour schedule."""

from __future__ import annotations

import fcntl
import json
import os
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from app.jobs import compact_snapshots, data_dir, sync_advisories, take_snapshot

DEFAULT_HOURS = (8, 15)
DEFAULT_TZ = "Asia/Singapore"


def _state_path():
    return data_dir() / "scheduler-state.json"


def _load() -> dict:
    path = _state_path()
    if not path.is_file():
        return {}
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _claim(slot: str) -> bool:
    """Return True only for the first attempt at this hour.

    Claimed before the snapshot so a crash or restart inside the 10-minute
    window cannot write the same hour again.
    """
    path = _state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = open(path.with_name(path.name + ".lock"), "a", encoding="utf-8")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = _load()
        if state.get(slot):
            return False
        state[slot] = True
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(json.dumps(state), encoding="utf-8")
        temporary.replace(path)
        return True
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def schedule_hours() -> tuple[int, ...]:
    raw = (os.environ.get("SCHEDULE_HOURS") or "").strip() or "8,15"
    hours: list[int] = []
    for part in raw.split(","):
        text = part.strip()
        if not text:
            continue
        try:
            hour = int(text)
        except ValueError as exc:
            raise ValueError(f"SCHEDULE_HOURS must be hours 0-23, got {raw!r}") from exc
        if hour < 0 or hour > 23:
            raise ValueError(f"SCHEDULE_HOURS must be hours 0-23, got {raw!r}")
        if hour not in hours:
            hours.append(hour)
    if not hours:
        raise ValueError("SCHEDULE_HOURS must list at least one hour")
    return tuple(hours)


def schedule_zone() -> ZoneInfo:
    name = (os.environ.get("SCHEDULE_TZ") or "").strip() or DEFAULT_TZ
    try:
        return ZoneInfo(name)
    except Exception as exc:
        raise ValueError(f"SCHEDULE_TZ is not a known timezone: {name}") from exc


def compact_hour(hours: tuple[int, ...] | None = None) -> int:
    """Hour when the daily compact runs. Defaults to the last SCHEDULE_HOURS hour."""
    hours = schedule_hours() if hours is None else hours
    raw = (os.environ.get("COMPACT_HOUR") or "").strip()
    if not raw:
        return max(hours)
    try:
        hour = int(raw)
    except ValueError as exc:
        raise ValueError(f"COMPACT_HOUR must be 0-23, got {raw!r}") from exc
    if hour < 0 or hour > 23:
        raise ValueError(f"COMPACT_HOUR must be 0-23, got {raw!r}")
    return hour


def run_compact_due(
    hours: tuple[int, ...] | None = None,
    zone: ZoneInfo | None = None,
) -> None:
    """Once a day after the final snapshot window: latest stamp per calendar day.

    The last SCHEDULE_HOURS hour uses minutes 0-9 for the snapshot. Compact
    waits until minutes 10-19 of that same hour so it cannot overlap or race
    the final write, and only runs if that snapshot slot was claimed.
    """
    hours = DEFAULT_HOURS if hours is None else hours
    zone = ZoneInfo(DEFAULT_TZ) if zone is None else zone
    now = datetime.now(zone)
    end = compact_hour(hours)
    if now.hour != end or now.minute < 10 or now.minute >= 20:
        return
    day = now.strftime("%Y-%m-%d")
    snapshot_slot = day + f"T{end:02d}"
    # Snapshot claims its slot before writing; skip until that finished.
    if not _load().get(snapshot_slot):
        return
    slot = day + "-compact"
    if not _claim(slot):
        return
    print(f"scheduler: compacting workbook for {slot}", flush=True)
    try:
        stats = compact_snapshots(zone=zone)
        print(
            "scheduler: compacted "
            f"{stats['before_rows']} → {stats['after_rows']} rows "
            f"(removed {stats['removed_rows']}, {stats['days']} day(s))",
            flush=True,
        )
    except Exception as exc:
        print(f"scheduler: compact failed: {exc}", flush=True)


def run_due(hours: tuple[int, ...] | None = None, zone: ZoneInfo | None = None) -> None:
    hours = DEFAULT_HOURS if hours is None else hours
    zone = ZoneInfo(DEFAULT_TZ) if zone is None else zone
    now = datetime.now(zone)
    if now.hour not in hours or now.minute >= 10:
        return
    slot = now.strftime("%Y-%m-%d") + f"T{now.hour:02d}"
    if not _claim(slot):
        return
    print(f"scheduler: running {slot}", flush=True)
    try:
        rows = take_snapshot()
        print(f"scheduler: snapshot wrote {len(rows)} rows", flush=True)
    except Exception as exc:
        print(f"scheduler: snapshot failed: {exc}", flush=True)
    try:
        print(sync_advisories(), flush=True)
    except (Exception, SystemExit) as exc:
        # Advisory sync uses SystemExit for HTTP errors. That is not an
        # Exception, and it used to kill this process before the slot was
        # recorded, so the container restarted and snapshotted again.
        print(f"scheduler: advisory sync failed: {exc}", flush=True)


def main() -> None:
    hours = schedule_hours()
    zone = schedule_zone()
    end = compact_hour(hours)
    times = ", ".join(f"{hour:02d}:00" for hour in hours)
    print(f"scheduler: waiting for {times} {zone.key}", flush=True)
    print(
        f"scheduler: daily compact at {end:02d}:10–{end:02d}:19 "
        f"(after {end:02d}:00 snapshot)",
        flush=True,
    )
    while True:
        try:
            run_due(hours, zone)
            run_compact_due(hours, zone)
        except Exception as exc:
            print(f"scheduler: {exc}", flush=True)
        time.sleep(30)


if __name__ == "__main__":
    main()
