"""Run the catalog snapshot and advisory sync at 08:00 and 15:00 Asia/Singapore."""

from __future__ import annotations

import json
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from app.jobs import data_dir, sync_advisories, take_snapshot

SGT = ZoneInfo("Asia/Singapore")
HOURS = (8, 15)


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


def run_due() -> None:
    now = datetime.now(SGT)
    if now.hour not in HOURS or now.minute >= 10:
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
    print("scheduler: waiting for 08:00 and 15:00 Asia/Singapore", flush=True)
    while True:
        try:
            run_due()
        except Exception as exc:
            print(f"scheduler: {exc}", flush=True)
        time.sleep(30)


if __name__ == "__main__":
    main()
