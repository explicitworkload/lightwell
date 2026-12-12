"""Local checks for the container app. No Red Hat calls."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="lw-app-")
os.environ["GAS_DIR"] = str(ROOT / "google-apps-script")
os.environ["APP_PASSWORD"] = ""
os.environ.pop("APP_SECRET", None)

from app import auth, catalog  # noqa: E402
from app import scheduler  # noqa: E402
from app.scheduler import compact_day, is_compact_day, schedule_hours, schedule_zone  # noqa: E402
from app.serve import process_commands  # noqa: E402
from app.server import create_app  # noqa: E402
from openpyxl import load_workbook  # noqa: E402

from app.store import (  # noqa: E402
    all_rows,
    append_rows,
    keep_latest_snapshot_per_day,
    workbook_path,
)


class CatalogTests(unittest.TestCase):
    def test_version_order(self) -> None:
        self.assertGreater(catalog.cmp_version_desc("3.6.9", "4.2.2"), 0)
        self.assertLess(catalog.cmp_version_desc("4.2.2", "3.6.9"), 0)

    def test_search_terms(self) -> None:
        self.assertEqual(catalog.split_search_terms("jackson, requests, jackson"), ["jackson", "requests"])
        coord = catalog.split_package_query("com.fasterxml.jackson.core:jackson-databind")
        self.assertEqual(coord["artifact"], "jackson-databind")


class WorkbookTests(unittest.TestCase):
    def test_same_snapshot_updates_the_row(self) -> None:
        folder = Path(os.environ["DATA_DIR"]) / "workbook"
        row = {
            "snapshot_at": "2026-12-07T08:00:00+08:00",
            "ecosystem": "maven",
            "security_level": "remediated",
            "packages": 10,
            "versions": 20,
        }
        append_rows(folder, [row])
        row["packages"] = 11
        append_rows(folder, [row])
        book = load_workbook(workbook_path(folder))
        try:
            sheet = book["Lightwell Catalog Summary"]
            self.assertEqual([cell.value for cell in sheet[1]], [
                "snapshot_at", "ecosystem", "security_level", "packages", "versions"
            ])
            self.assertEqual(sheet.max_row, 2)
            self.assertEqual(sheet["D2"].value, 11)
        finally:
            book.close()
        self.assertEqual(all_rows(folder)[0]["packages"], 11)

    def test_keep_latest_snapshot_per_day(self) -> None:
        rows = [
            {
                "t": "2026-12-11T08:00:00+08:00",
                "ecosystem": "maven",
                "level": "remediated",
                "packages": 1,
                "versions": 1,
            },
            {
                "t": "2026-12-11T15:00:00+08:00",
                "ecosystem": "maven",
                "level": "remediated",
                "packages": 2,
                "versions": 2,
            },
            {
                "t": "2026-12-11T23:00:00+08:00",
                "ecosystem": "maven",
                "level": "remediated",
                "packages": 3,
                "versions": 3,
            },
            {
                "t": "2026-12-12T08:00:00+08:00",
                "ecosystem": "python",
                "level": "validated",
                "packages": 4,
                "versions": 4,
            },
        ]
        kept = keep_latest_snapshot_per_day(rows)
        self.assertEqual(
            [(row["t"], row["packages"]) for row in kept],
            [
                ("2026-12-11T23:00:00+08:00", 3),
                ("2026-12-12T08:00:00+08:00", 4),
            ],
        )


class AccessTests(unittest.TestCase):
    def test_owner_cannot_be_removed(self) -> None:
        folder = Path(os.environ["DATA_DIR"])
        ok, error = auth.remove_user(folder, auth.owner_email())
        self.assertFalse(ok)
        self.assertIn("owner", error)
        ok, error = auth.add_user(folder, "teammate@redhat.com")
        self.assertTrue(ok)
        self.assertTrue(auth.is_approved(folder, "teammate@redhat.com"))


class WebTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(os.environ["DATA_DIR"])
        append_rows(
            self.folder,
            [
                {
                    "snapshot_at": "2026-11-26T15:00:00+08:00",
                    "ecosystem": "maven",
                    "security_level": "remediated",
                    "packages": 7606,
                    "versions": 14980,
                },
                {
                    "snapshot_at": "2026-11-27T15:00:00+08:00",
                    "ecosystem": "maven",
                    "security_level": "remediated",
                    "packages": 7626,
                    "versions": 15000,
                },
            ],
        )
        self.client = create_app().test_client()

    def test_dashboard_and_pages(self) -> None:
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn(b"Package Trend", home.data)
        self.assertIn(b"data-eco=\"maven\"", home.data)
        self.assertIn(b"7626", home.data)
        self.assertIn(b"/snapshots.xlsx", home.data)
        downloaded = self.client.get("/snapshots.xlsx")
        try:
            self.assertEqual(downloaded.status_code, 200)
            self.assertIn(b"PK", downloaded.data[:2])
        finally:
            downloaded.close()
        browser = self.client.get("/browser")
        self.assertEqual(browser.status_code, 200)
        self.assertIn(b"Catalog Browser", browser.data)
        self.assertLess(
            browser.data.find(b"/static/gas-shim.js"),
            browser.data.find(b"google.script.run"),
        )
        via_query = self.client.get("/?page=browser")
        self.assertEqual(via_query.status_code, 200)
        self.assertIn(b"Catalog Browser", via_query.data)
        self.assertIn(b"page=registry&path=", via_query.data)
        self.assertIn(b"data-webapp-base=", via_query.data)
        self.assertNotIn(b"showAccess", browser.data)
        self.assertEqual(len(all_rows(self.folder)), 2)

    def test_blank_when_password_and_unknown_email(self) -> None:
        os.environ["APP_PASSWORD"] = "secret"
        try:
            client = create_app().test_client()
            denied = client.post("/login", data={"email": "other@redhat.com", "password": "secret", "next": "/"})
            self.assertEqual(denied.status_code, 200)
            self.assertNotIn(b"Access Denied", denied.data)
            self.assertNotIn(b"Catalog Browser", denied.data)
            signed = client.post("/login", data={"email": auth.owner_email(), "password": "secret", "next": "/"})
            self.assertEqual(signed.status_code, 302)
        finally:
            os.environ["APP_PASSWORD"] = ""


class ScheduleTests(unittest.TestCase):
    def test_defaults_are_singapore_morning_and_afternoon(self) -> None:
        os.environ.pop("SCHEDULE_HOURS", None)
        os.environ.pop("SCHEDULE_TZ", None)
        self.assertEqual(schedule_hours(), (8, 15))
        self.assertEqual(schedule_zone().key, "Asia/Singapore")

    def test_hours_and_timezone_come_from_the_environment(self) -> None:
        os.environ["SCHEDULE_HOURS"] = "9, 9, 21"
        os.environ["SCHEDULE_TZ"] = "UTC"
        try:
            self.assertEqual(schedule_hours(), (9, 21))
            self.assertEqual(schedule_zone().key, "UTC")
        finally:
            os.environ.pop("SCHEDULE_HOURS", None)
            os.environ.pop("SCHEDULE_TZ", None)

    def test_one_container_starts_scheduler_and_web(self) -> None:
        os.environ["PORT"] = "8080"
        try:
            scheduler, web = process_commands()
        finally:
            os.environ.pop("PORT", None)
        self.assertEqual(scheduler[-2:], ["-m", "app.scheduler"])
        self.assertIn("app.server:app", web)
        self.assertNotIn("app.scheduler", web)

    def test_bad_hour_is_rejected(self) -> None:
        os.environ["SCHEDULE_HOURS"] = "8,24"
        try:
            with self.assertRaises(ValueError):
                schedule_hours()
        finally:
            os.environ.pop("SCHEDULE_HOURS", None)

    def test_compact_day_defaults_to_last_of_month(self) -> None:
        from datetime import datetime
        from zoneinfo import ZoneInfo

        os.environ.pop("COMPACT_DAY", None)
        self.assertEqual(compact_day(), "last")
        zone = ZoneInfo("Asia/Singapore")
        self.assertTrue(is_compact_day(datetime(2026, 12, 31, 8, 0, tzinfo=zone)))
        self.assertFalse(is_compact_day(datetime(2026, 12, 30, 8, 0, tzinfo=zone)))
        os.environ["COMPACT_DAY"] = "1"
        try:
            self.assertEqual(compact_day(), "1")
            self.assertTrue(is_compact_day(datetime(2026, 12, 1, 8, 0, tzinfo=zone)))
        finally:
            os.environ.pop("COMPACT_DAY", None)

    def test_one_slot_survives_advisory_sync_exit(self) -> None:
        from datetime import datetime
        from zoneinfo import ZoneInfo

        folder = tempfile.mkdtemp(prefix="lw-sched-")
        previous = os.environ.get("DATA_DIR")
        snaps: list[int] = []

        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime(2026, 12, 12, 15, 2, tzinfo=tz)

        real_datetime = scheduler.datetime
        real_snapshot = scheduler.take_snapshot
        real_sync = scheduler.sync_advisories

        def snapshot():
            snaps.append(1)
            return []

        def sync():
            raise SystemExit("HTTP 403 fetching predisclosure")

        os.environ["DATA_DIR"] = folder
        scheduler.datetime = Clock
        scheduler.take_snapshot = snapshot
        scheduler.sync_advisories = sync
        try:
            zone = ZoneInfo("Asia/Singapore")
            scheduler.run_due((15,), zone)
            scheduler.run_due((15,), zone)
        finally:
            scheduler.datetime = real_datetime
            scheduler.take_snapshot = real_snapshot
            scheduler.sync_advisories = real_sync
            if previous is None:
                os.environ.pop("DATA_DIR", None)
            else:
                os.environ["DATA_DIR"] = previous
        self.assertEqual(snaps, [1])


if __name__ == "__main__":
    unittest.main()
