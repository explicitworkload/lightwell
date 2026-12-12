"""Snapshot history in an Excel workbook. Replaces the Google Sheet.

The file lives in the data directory, which docker-compose mounts at
docker/data on the host. Sheet name and columns match the Apps Script sheet.
"""

from __future__ import annotations

import fcntl
import os
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from openpyxl import Workbook, load_workbook

HEADERS = ("snapshot_at", "ecosystem", "security_level", "packages", "versions")
DRIVE_WORKBOOK = "Lightwell Catalog Summary.xlsx"
DRIVE_SHEET = "Lightwell Catalog Summary"
FALLBACK_WORKBOOK = "catalog-snapshots.xlsx"
DEFAULT_COMPACT_TZ = "Asia/Singapore"


def workbook_path(data_dir: Path) -> Path:
    configured = (os.environ.get("SNAPSHOT_XLSX") or "").strip()
    if configured:
        path = Path(configured)
        return path if path.is_absolute() else data_dir / path
    drive = data_dir / DRIVE_WORKBOOK
    if drive.is_file():
        return drive
    fallback = data_dir / FALLBACK_WORKBOOK
    if fallback.is_file():
        return fallback
    return drive


def _locked(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(path.with_name(path.name + ".lock"), "a", encoding="utf-8")
    fcntl.flock(handle, fcntl.LOCK_EX)
    return handle


def _unlock(handle) -> None:
    fcntl.flock(handle, fcntl.LOCK_UN)
    handle.close()


def _header_matches(sheet) -> bool:
    found = tuple(str(sheet.cell(1, column).value or "").strip() for column in range(1, 6))
    return found == HEADERS


def _open(path: Path):
    if path.is_file():
        book = load_workbook(path)
        if _sheet(book) is not None:
            return book
        sheet = book.create_sheet(DRIVE_SHEET)
        sheet.append(list(HEADERS))
        return book
    book = Workbook()
    sheet = book.active
    sheet.title = DRIVE_SHEET
    sheet.append(list(HEADERS))
    sheet.freeze_panes = "A2"
    return book


def _sheet(book):
    if DRIVE_SHEET in book.sheetnames and _header_matches(book[DRIVE_SHEET]):
        return book[DRIVE_SHEET]
    for name in book.sheetnames:
        sheet = book[name]
        if _header_matches(sheet):
            return sheet
    if DRIVE_SHEET in book.sheetnames:
        return book[DRIVE_SHEET]
    return None


def _save(book, path: Path) -> None:
    temporary = path.with_name(path.name + ".tmp")
    book.save(temporary)
    temporary.replace(path)


def ensure_workbook(data_dir: Path) -> Path:
    path = workbook_path(data_dir)
    handle = _locked(path)
    try:
        book = _open(path)
        try:
            _save(book, path)
        finally:
            book.close()
    finally:
        _unlock(handle)
    return path


def append_rows(data_dir: Path, rows: list[dict]) -> None:
    path = workbook_path(data_dir)
    handle = _locked(path)
    try:
        book = _open(path)
        try:
            _write_rows(book, rows)
            _save(book, path)
        finally:
            book.close()
    finally:
        _unlock(handle)


def _cell_text(value) -> str:
    if value is None:
        return ""
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value).strip()


def _cell_int(value) -> int:
    if value is None or value == "":
        return 0
    return int(float(value))


def _write_rows(book, rows: list[dict]) -> None:
    sheet = _sheet(book)
    if sheet is None:
        raise RuntimeError("Workbook has no Catalog Summary sheet.")
    existing: dict[tuple[str, str, str], int] = {}
    for index in range(2, sheet.max_row + 1):
        stamp = _cell_text(sheet.cell(index, 1).value)
        ecosystem = _cell_text(sheet.cell(index, 2).value)
        level = _cell_text(sheet.cell(index, 3).value)
        if stamp:
            existing[(stamp, ecosystem, level)] = index
    for row in rows:
        stamp = str(row.get("snapshot_at") or "")
        ecosystem = str(row.get("ecosystem") or "")
        level = str(row.get("security_level") or "")
        values = [
            stamp,
            ecosystem,
            level,
            int(row.get("packages") or 0),
            int(row.get("versions") or 0),
        ]
        key = (stamp, ecosystem, level)
        if key in existing:
            for column, value in enumerate(values, start=1):
                sheet.cell(existing[key], column, value)
        else:
            sheet.append(values)
            existing[key] = sheet.max_row


def all_rows(data_dir: Path) -> list[dict]:
    path = workbook_path(data_dir)
    if not path.is_file():
        return []
    handle = _locked(path)
    try:
        book = load_workbook(path, data_only=True)
        try:
            found = _read_rows(book)
        finally:
            book.close()
    finally:
        _unlock(handle)
    found.sort(key=lambda row: (row["t"], row["ecosystem"], row["level"]))
    return found


def _read_rows(book) -> list[dict]:
    sheet = _sheet(book)
    if sheet is None:
        return []
    found = []
    for index in range(2, sheet.max_row + 1):
        stamp = _cell_text(sheet.cell(index, 1).value)
        if not stamp:
            continue
        found.append(
            {
                "t": stamp,
                "ecosystem": _cell_text(sheet.cell(index, 2).value),
                "level": _cell_text(sheet.cell(index, 3).value),
                "packages": _cell_int(sheet.cell(index, 4).value),
                "versions": _cell_int(sheet.cell(index, 5).value),
            }
        )
    return found


def parse_snapshot_at(stamp: str) -> datetime:
    text = _cell_text(stamp)
    if text.endswith("Z"):
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=ZoneInfo(DEFAULT_COMPACT_TZ))
    return parsed


def keep_latest_snapshot_per_day(
    rows: list[dict],
    *,
    zone: ZoneInfo | None = None,
) -> list[dict]:
    """Keep only the latest snapshot_at for each calendar day in zone."""
    zone = ZoneInfo(DEFAULT_COMPACT_TZ) if zone is None else zone
    best_stamp: dict[str, tuple[datetime, str]] = {}
    for row in rows:
        stamp = _cell_text(row.get("t") or row.get("snapshot_at") or "")
        if not stamp:
            continue
        when = parse_snapshot_at(stamp)
        day = when.astimezone(zone).date().isoformat()
        current = best_stamp.get(day)
        if current is None or when > current[0]:
            best_stamp[day] = (when, stamp)
    keep = {stamp for _when, stamp in best_stamp.values()}
    kept = [
        row
        for row in rows
        if _cell_text(row.get("t") or row.get("snapshot_at") or "") in keep
    ]
    kept.sort(
        key=lambda row: (
            _cell_text(row.get("t") or row.get("snapshot_at") or ""),
            _cell_text(row.get("ecosystem") or ""),
            _cell_text(row.get("level") or row.get("security_level") or ""),
        )
    )
    return kept


def _replace_sheet_rows(book, rows: list[dict]) -> None:
    sheet = _sheet(book)
    if sheet is None:
        raise RuntimeError("Workbook has no Catalog Summary sheet.")
    if sheet.max_row > 1:
        sheet.delete_rows(2, sheet.max_row - 1)
    for row in rows:
        sheet.append(
            [
                _cell_text(row.get("t") or row.get("snapshot_at") or ""),
                _cell_text(row.get("ecosystem") or ""),
                _cell_text(row.get("level") or row.get("security_level") or ""),
                _cell_int(row.get("packages")),
                _cell_int(row.get("versions")),
            ]
        )


def compact_workbook(
    data_dir: Path,
    *,
    zone: ZoneInfo | None = None,
) -> dict[str, int]:
    """Rewrite the workbook so each calendar day keeps only its latest snapshot."""
    zone = ZoneInfo(DEFAULT_COMPACT_TZ) if zone is None else zone
    path = workbook_path(data_dir)
    handle = _locked(path)
    try:
        book = _open(path)
        try:
            before = _read_rows(book)
            after = keep_latest_snapshot_per_day(before, zone=zone)
            if len(after) != len(before):
                _replace_sheet_rows(book, after)
                _save(book, path)
            days = len(
                {
                    parse_snapshot_at(row["t"]).astimezone(zone).date().isoformat()
                    for row in after
                    if row.get("t")
                }
            )
            return {
                "before_rows": len(before),
                "after_rows": len(after),
                "removed_rows": len(before) - len(after),
                "days": days,
            }
        finally:
            book.close()
    finally:
        _unlock(handle)


def compact_workbook_file(
    path: Path,
    *,
    zone: ZoneInfo | None = None,
) -> dict[str, int]:
    """Compact a workbook at an explicit path (one-off / Downloads)."""
    zone = ZoneInfo(DEFAULT_COMPACT_TZ) if zone is None else zone
    path = Path(path)
    handle = _locked(path)
    try:
        book = load_workbook(path)
        try:
            before = _read_rows(book)
            after = keep_latest_snapshot_per_day(before, zone=zone)
            _replace_sheet_rows(book, after)
            _save(book, path)
            days = len(
                {
                    parse_snapshot_at(row["t"]).astimezone(zone).date().isoformat()
                    for row in after
                    if row.get("t")
                }
            )
            return {
                "before_rows": len(before),
                "after_rows": len(after),
                "removed_rows": len(before) - len(after),
                "days": days,
            }
        finally:
            book.close()
    finally:
        _unlock(handle)
