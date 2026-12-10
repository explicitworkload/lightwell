"""Run the catalog snapshot and advisory sync on a daily hour schedule."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from app.jobs import data_dir, sync_advisories, take_snapshot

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


def _mark(slot: str) -> None:
    state = _load()
    state[slot] = True
    path = _state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state), encoding="utf-8")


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


def run_due(hours: tuple[int, ...] | None = None, zone: ZoneInfo | None = None) -> None:
    hours = DEFAULT_HOURS if hours is None else hours
    zone = ZoneInfo(DEFAULT_TZ) if zone is None else zone
    now = datetime.now(zone)
    if now.hour not in hours or now.minute >= 10:
        return
    slot = now.strftime("%Y-%m-%d") + f"T{now.hour:02d}"
    if _load().get(slot):
        return
    print(f"scheduler: running {slot}", flush=True)
    try:
        rows = take_snapshot()
        print(f"scheduler: snapshot wrote {len(rows)} rows", flush=True)
    except Exception as exc:
        print(f"scheduler: snapshot failed: {exc}", flush=True)
    try:
        print(sync_advisories(), flush=True)
    except Exception as exc:
        print(f"scheduler: advisory sync failed: {exc}", flush=True)
    _mark(slot)


def main() -> None:
    hours = schedule_hours()
    zone = schedule_zone()
    times = ", ".join(f"{hour:02d}:00" for hour in hours)
    print(f"scheduler: waiting for {times} {zone.key}", flush=True)
    while True:
        try:
            run_due(hours, zone)
        except Exception as exc:
            print(f"scheduler: {exc}", flush=True)
        time.sleep(30)


if __name__ == "__main__":
    main()
