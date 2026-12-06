# Lightwell catalog

Local replacement for the Google Apps Script catalog app. The web UI and a scheduler run in Docker. Snapshot history is an Excel workbook on your machine, in place of the Google Sheet.

## Start

From this folder:

```bash
cp env.example .env
docker compose up --build
```

Fill in `.env` before the first start. Then open http://127.0.0.1:8080.

Leave `APP_PASSWORD` empty to open the app as the owner. Set it when you want a sign-in form. An email that is not on the Access page gets a blank page.

## Excel workbook

Each snapshot is written to:

```text
docker/data/catalog-snapshots.xlsx
```

The sheet is `CatalogSummary`. The columns are the same as the Google Sheet: `snapshot_at`, `ecosystem`, `security_level`, `packages`, `versions`. Running a snapshot again for the same time updates those rows.

`docker/data/` is created on first start. It also holds the advisory index and the access list. That folder is gitignored.

The dashboard **Workbook** link downloads the same file. Close the file in Excel before the next snapshot if the app cannot replace it while it is open.

## What runs

| Container | Role |
| --- | --- |
| `web` | Dashboard, catalog browser, recent releases, CVE lookup, dependency match, access list, registry proxy |
| `scheduler` | Snapshot, then advisory sync, at 08:00 and 15:00 Asia/Singapore |

The dashboard buttons do the same jobs immediately. Advisory sync downloads the registry index into `docker/data/osv-cache` and can take a while. The page returns as soon as the sync starts.

From this folder you can also run:

```bash
docker compose exec web python -m app.jobs snapshot
docker compose exec web python -m app.jobs osv
```

Add `--force` to `osv` to re-download advisory files that are already cached.

## Credentials

Use one catalog credential, not both:

- Hybrid Console service account: `RH_CLIENT_ID` and `RH_CLIENT_SECRET`
- Offline token: `OFFLINE_TOKEN`

`LW_USER` and `LW_TOKEN` are the registry Basic Auth pair for `packages.redhat.com`. They are used by the registry proxy and the advisory sync. They are not a substitute for the catalog API credential.

## Environment

| Variable | Purpose |
| --- | --- |
| `RH_CLIENT_ID`, `RH_CLIENT_SECRET` | Service account for the catalog API |
| `OFFLINE_TOKEN` | Offline token for the catalog API, used when no service account is set |
| `LW_USER`, `LW_TOKEN` | Registry username and token |
| `ACCESS_OWNER_EMAIL` | Owner. Defaults to `jgoh@redhat.com` |
| `APP_PASSWORD` | Shared sign-in password. Empty means the app opens as the owner |
| `APP_SECRET` | Session signing key. Generated and stored in `docker/data` when empty |
| `PORT` | Host port. Defaults to `8080` |
| `SNAPSHOT_XLSX` | Workbook file name inside `docker/data`. Defaults to `catalog-snapshots.xlsx` |

Do not commit `.env` or `docker/data/`.

The Apps Script project under `google-apps-script/` is unchanged. This container does not read or write the Google Sheet.
