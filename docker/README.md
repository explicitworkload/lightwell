# Lightwell catalog

Local replacement for the Google Apps Script catalog app. One Podman container serves the web UI and runs the daily snapshot schedule. Snapshot history is an Excel workbook on your machine, in place of the Google Sheet.

## Start

From this folder:

```bash
cp env.example .env
podman compose up --build
```

Fill in `.env` before the first start. Then open http://127.0.0.1:8080.

Leave `APP_PASSWORD` empty to open the app as the owner. Set it when you want a sign-in form. An email that is not on the Access page gets a blank page.

## Reboot

`restart: always` makes Podman start this container again after a crash or a reboot. On RHEL, boot start is done by `podman-restart.service`, which only starts containers whose policy is `always`.

For rootful Podman:

```bash
sudo systemctl enable --now podman-restart.service
```

For rootless Podman, enable lingering so the user session starts at boot:

```bash
sudo loginctl enable-linger "$USER"
systemctl --user enable --now podman-restart.service
```

Recreate the container after changing the restart policy so the running container picks it up.

## Excel workbook

The container mounts the host folder `DATA_MOUNT` at `/data`. The `:Z` on that mount lets SELinux allow the container to read and write the folder. The default is `docker/data`. To put the files on another drive, set this in `.env`:

```text
DATA_MOUNT=/docker/lightwell
```

Create that folder before `podman compose up` if it does not already exist. The app reads the old Drive exports when they are in that folder:

- `Lightwell Catalog Summary.xlsx`, sheet `Lightwell Catalog Summary` — snapshot history
- `osv-advisories.json` — CVE / RHLW lookup
- `osv-severity-index.json` — version severity badges in the catalog browser

New snapshots are written into that same workbook. The columns are `snapshot_at`, `ecosystem`, `security_level`, `packages`, and `versions`. Running a snapshot again for the same time updates those rows.

`docker/data/` is gitignored. A path outside this repo, such as `/docker/lightwell`, is outside git as well.

The dashboard **Workbook** link downloads the same file. Close the file in Excel before the next snapshot if the app cannot replace it while it is open.

## What runs

| Service | Image | Role |
| --- | --- | --- |
| `lightwell` | `lightwell` | Dashboard, catalog browser, recent releases, CVE lookup, dependency match, access list, and registry proxy. The same container also takes a snapshot and syncs advisories once in each `SCHEDULE_HOURS` hour. Defaults to 08:00 and 15:00 `Asia/Singapore`. At the last scheduled hour each day it also compacts the workbook to one snapshot per day. |

The dashboard buttons do the same jobs immediately. Advisory sync downloads the registry index into `osv-cache` inside `DATA_MOUNT` and can take a while. The page returns as soon as the sync starts.

From this folder you can also run:

```bash
podman compose exec lightwell python -m app.jobs snapshot
podman compose exec lightwell python -m app.jobs osv
podman compose exec lightwell python -m app.jobs compact
```

Add `--force` to `osv` to re-download advisory files that are already cached.

`compact` keeps only the latest `snapshot_at` for each calendar day (in `SCHEDULE_TZ`), so a day with 08:00 / 15:00 / 23:00 runs becomes a single set of six rows. The scheduler does the same every day in minutes 10–19 of the last `SCHEDULE_HOURS` hour (override with `COMPACT_HOUR`), after that hour’s snapshot window (minutes 0–9) has finished.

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
| `APP_SECRET` | Session signing key. Generated and stored in the mounted data folder when empty |
| `PORT` | Host port. Defaults to `8080` |
| `DATA_MOUNT` | Host folder mounted at `/data`. Defaults to `./data`. Example: `/docker/lightwell` |
| `SCHEDULE_HOURS` | Comma-separated hours, `0`–`23`, when the scheduler runs. Defaults to `8,15` |
| `SCHEDULE_TZ` | Timezone for those hours. Defaults to `Asia/Singapore` |
| `COMPACT_HOUR` | Hour for the daily workbook compact (`:10`–`:19` after the snapshot). Defaults to the last `SCHEDULE_HOURS` hour |
| `SNAPSHOT_XLSX` | Workbook file name inside that folder. Defaults to `Lightwell Catalog Summary.xlsx` when that file is present |

Do not commit `.env` or `docker/data/`.

The Apps Script project under `google-apps-script/` is unchanged. This container does not read or write the Google Sheet.
