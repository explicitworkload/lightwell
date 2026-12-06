"""Snapshot history in an Excel workbook. Replaces the Google Sheet.

The file lives in the data directory, which docker-compose mounts at
docker/data on the host. Sheet name and columns match the Apps Script sheet.
"""

from __future__ import annotations

import fcntl
import os
from pathlib import Path

from openpyxl import Workbook, load_workbook

HEADERS = ("snapshot_at", "ecosystem", "security_level", "packages", "versions")
SHEET_NAME = "CatalogSummary"


def workbook_path(data_dir: Path) -> Path:
    name = (os.environ.get("SNAPSHOT_XLSX") or "catalog-snapshots.xlsx").strip()
    path = Path(name)
    if not path.is_absolute():
        path = data_dir / path
    return path


def _locked(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(path.with_name(path.name + ".lock"), "a", encoding="utf-8")
    fcntl.flock(handle, fcntl.LOCK_EX)
    return handle


def _unlock(handle) -> None:
    fcntl.flock(handle, fcntl.LOCK_UN)
    handle.close()


def _open(path: Path):
    if path.is_file():
        book = load_workbook(path)
        if SHEET_NAME in book.sheetnames:
            return book
        sheet = book.create_sheet(SHEET_NAME)
        sheet.append(list(HEADERS))
        return book
    book = Workbook()
    sheet = book.active
    sheet.title = SHEET_NAME
    sheet.append(list(HEADERS))
    sheet.freeze_panes = "A2"
    return book


def _sheet(book):
    return book[SHEET_NAME]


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


def _write_rows(book, rows: list[dict]) -> None:
    sheet = _sheet(book)
    existing: dict[tuple[str, str, str], int] = {}
    for index in range(2, sheet.max_row + 1):
        stamp = str(sheet.cell(index, 1).value or "")
        ecosystem = str(sheet.cell(index, 2).value or "")
        level = str(sheet.cell(index, 3).value or "")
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
    if SHEET_NAME not in book.sheetnames:
        return []
    sheet = book[SHEET_NAME]
    found = []
    for index in range(2, sheet.max_row + 1):
        stamp = str(sheet.cell(index, 1).value or "").strip()
        if not stamp:
            continue
        found.append(
            {
                "t": stamp,
                "ecosystem": str(sheet.cell(index, 2).value or ""),
                "level": str(sheet.cell(index, 3).value or ""),
                "packages": int(sheet.cell(index, 4).value or 0),
                "versions": int(sheet.cell(index, 5).value or 0),
            }
        )
    return found
