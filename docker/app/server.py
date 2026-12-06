"""Lightwell catalog web app for the local container."""

from __future__ import annotations

import fcntl
import html
import os
import re
import threading
from pathlib import Path

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, send_file, session, url_for

from app import auth, catalog, osvindex, registry
from app.jobs import data_dir, sync_advisories, take_snapshot
from app.store import all_rows, ensure_workbook

_OSV_LOCK = threading.Lock()
SERIES = [
    ("maven|validated", "Java · Validated", "#34d399"),
    ("maven|remediated", "Java · Remediated", "#2dd4bf"),
    ("python|validated", "Python · Validated", "#60a5fa"),
    ("python|remediated", "Python · Remediated", "#93c5fd"),
    ("npm|validated", "Npm · Validated", "#fb923c"),
    ("npm|remediated", "Npm · Remediated", "#fbbf24"),
]
PAGES = {
    "browser": "Browser",
    "recent": "Recent",
    "cve": "Cve",
    "match": "Match",
    "access": "Allowlist",
}


def gas_dir() -> Path:
    configured = os.environ.get("GAS_DIR")
    if configured:
        return Path(configured)
    here = Path(__file__).resolve()
    for candidate in (here.parents[1] / "google-apps-script", here.parents[2] / "google-apps-script"):
        if candidate.is_dir():
            return candidate
    return here.parents[2] / "google-apps-script"


def _secret(path: Path) -> str:
    configured = (os.environ.get("APP_SECRET") or "").strip()
    if configured:
        return configured
    file_path = path / "app-secret"
    path.mkdir(parents=True, exist_ok=True)
    if file_path.is_file():
        return file_path.read_text(encoding="utf-8").strip()
    token = os.urandom(32).hex()
    try:
        fd = os.open(file_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return file_path.read_text(encoding="utf-8").strip()
    try:
        os.write(fd, token.encode("utf-8"))
    finally:
        os.close(fd)
    return token


def blank_page() -> Response:
    html = "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'/><title>\u200b</title></head><body></body></html>"
    return Response(html, mimetype="text/html")


def current_email() -> str:
    if not auth.app_password():
        return auth.owner_email()
    return str(session.get("email") or "")


def page_context(show_access: bool) -> dict:
    base = request.url_root.rstrip("/")
    return {
        "styles": (gas_dir() / "Styles.html").read_text(encoding="utf-8"),
        "showAccess": show_access,
        "webAppBase": base,
        "webAppKey": "",
        "urlDashboard": base + "/",
        "urlBrowser": base + "/browser",
        "urlRecent": base + "/recent",
        "urlCve": base + "/cve",
        "urlMatch": base + "/match",
        "urlAccess": base + "/access",
    }


def render_gas(filename: str, show_access: bool) -> str:
    raw = (gas_dir() / f"{filename}.html").read_text(encoding="utf-8")
    raw = raw.replace("<?!= include('Styles'); ?>", "{{ styles|safe }}")
    raw = raw.replace("<? if (showAccess) { ?>", "{% if showAccess %}")
    raw = raw.replace("<? } ?>", "{% endif %}")
    raw = re.sub(r"<\?=\s*([A-Za-z0-9_]+)\s*\?>", r"{{ \1 }}", raw)
    raw = raw.replace(
        "run syncOsvIndex in Apps Script",
        "run Sync Advisories on the dashboard",
    )
    raw = raw.replace(
        "In Apps Script, run syncOsvIndexForce once, then search again.",
        "Run Sync Advisories on the dashboard, then search again.",
    )
    raw = raw.replace(
        "Only these Google accounts can open the app. The deployment stays “Execute as: Me”. Set “Who has access” to anyone in Red Hat, then this list decides who gets in.",
        "Only these email addresses can open the app. Each person signs in with the shared password.",
    )
    raw = re.sub(
        r"(<body\b[^>]*>)",
        r'\1\n<script src="/static/gas-shim.js"></script>',
        raw,
        count=1,
        flags=re.I,
    )
    from flask import render_template_string

    return render_template_string(raw, **page_context(show_access))


def catalog_payload() -> dict:
    return {
        "rows": all_rows(data_dir()),
        "defaultDays": 30,
        "pageSize": 24,
        "series": [{"key": key, "label": label, "color": color} for key, label, color in SERIES],
    }


def dispatch(name: str, payload: dict, email: str) -> dict:
    folder = data_dir()
    if name == "apiAccessList":
        if not auth.is_admin(email):
            return {"ok": False, "error": "Only the owner can manage access."}
        return {"ok": True, "email": email, "users": auth.rows(folder)}
    if name == "apiAccessAdd":
        if not auth.is_admin(email):
            return {"ok": False, "error": "Only the owner can manage access."}
        ok, error = auth.add_user(folder, str(payload or ""))
        if not ok:
            return {"ok": False, "error": error}
        return {"ok": True, "users": auth.rows(folder)}
    if name == "apiAccessRemove":
        if not auth.is_admin(email):
            return {"ok": False, "error": "Only the owner can manage access."}
        ok, error = auth.remove_user(folder, str(payload or ""))
        if not ok:
            return {"ok": False, "error": error}
        return {"ok": True, "users": auth.rows(folder)}
    if name == "apiCatalogSearch":
        return catalog.catalog_search(payload)
    if name == "apiCatalogRecent":
        return catalog.catalog_recent(payload)
    if name == "apiCatalogVersions":
        return catalog.catalog_versions(
            payload,
            "missing",
            lambda rows, package: osvindex.apply_severity(folder, rows, package),
        )
    if name == "apiCatalogAdvisories":
        return catalog.catalog_advisories(payload)
    if name == "apiAdvisoryLookup":
        query = str(payload.get("query") or payload.get("cve_id") or "").strip()
        found = osvindex.lookup(folder, query, payload.get("severity_min"))
        if found.get("status") != "missing":
            return found
        if re.match(r"^cve-\d{4}-", query, flags=re.I):
            listed = catalog.catalog_advisories(
                {"cve_id": query, "severity_min": payload.get("severity_min"), "limit": 50}
            )
            data = []
            for row in listed.get("data") or []:
                score = row.get("severity_score")
                try:
                    score_value = float(score) if score is not None else None
                except (TypeError, ValueError):
                    score_value = None
                fixed = list(row.get("fixed_versions") or [])
                if not fixed and row.get("package_version"):
                    fixed = [row["package_version"]]
                data.append(
                    {
                        "id": row.get("advisory_id") or "",
                        "summary": row.get("summary") or "",
                        "details": row.get("details") or "",
                        "published": str(row.get("published") or "")[:10],
                        "score": score_value,
                        "severity": row.get("severity") or "",
                        "cves": [],
                        "aliases": [],
                        "refs": row.get("reference_urls") or [],
                        "packages": [
                            {
                                "name": row.get("package_name") or "",
                                "ecosystem": "",
                                "base": "",
                                "fixed": fixed,
                            }
                        ],
                    }
                )
            return {
                "ok": True,
                "status": "catalog",
                "updated_at": "",
                "total": len(data),
                "note": "Advisory index is not built yet. These rows are from the catalog API.",
                "data": data,
            }
        return {
            "ok": False,
            "error": "Advisory index not built yet. Run Sync Advisories on the dashboard, then search again.",
        }
    if name == "apiDependencyMatch":
        return catalog.dependency_match(payload)
    abort(404)


def create_app() -> Flask:
    folder = data_dir()
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )
    app.secret_key = _secret(folder)

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/snapshots.xlsx")
    def snapshots_xlsx():
        path = ensure_workbook(data_dir())
        return send_file(
            path,
            as_attachment=True,
            download_name="catalog-snapshots.xlsx",
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )

    @app.before_request
    def require_login():
        if request.endpoint in {"healthz", "static", "login"}:
            return None
        email = current_email()
        if not email:
            nxt = request.full_path if request.query_string else request.path
            return redirect(url_for("login", next=nxt))
        if not auth.is_approved(folder, email):
            return blank_page()
        return None

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if not auth.app_password():
            return redirect("/")
        nxt = request.values.get("next") or "/"
        if not str(nxt).startswith("/"):
            nxt = "/"
        error = ""
        if request.method == "POST":
            email = auth.normalize_email(request.form.get("email") or "")
            password = request.form.get("password") or ""
            if password != auth.app_password():
                error = "Wrong password."
            elif not auth.is_approved(folder, email):
                return blank_page()
            else:
                session["email"] = email
                return redirect(nxt)
        return render_template("login.html", error=error, next_url=nxt)

    @app.get("/")
    def dashboard():
        page = (request.args.get("page") or "").strip().lower()
        if page == "registry":
            return registry_proxy()
        if page in PAGES:
            return gas_page(page)
        if (request.args.get("action") or "").strip().lower() == "run":
            return job_snapshot()
        email = current_email()
        notice = session.pop("notice", "")
        return render_template(
            "dashboard.html",
            show_access=auth.is_admin(email),
            notice=notice,
            catalog=catalog_payload(),
        )

    @app.post("/jobs/snapshot")
    def job_snapshot():
        if not auth.is_admin(current_email()):
            return blank_page()
        try:
            rows = take_snapshot()
            session["notice"] = f"Snapshot wrote {len(rows)} rows."
        except Exception as exc:
            session["notice"] = f"Snapshot failed: {exc}"
        return redirect("/")

    @app.post("/jobs/osv")
    def job_osv():
        if not auth.is_admin(current_email()):
            return blank_page()
        if not _OSV_LOCK.acquire(blocking=False):
            session["notice"] = "Advisory sync is already running."
            return redirect("/")
        lock_path = data_dir() / "osv.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(lock_path, "a", encoding="utf-8")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            handle.close()
            _OSV_LOCK.release()
            session["notice"] = "Advisory sync is already running."
            return redirect("/")

        def run() -> None:
            try:
                print(sync_advisories(), flush=True)
            except Exception as exc:
                print(f"advisory sync failed: {exc}", flush=True)
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)
                handle.close()
                _OSV_LOCK.release()

        threading.Thread(target=run, daemon=True).start()
        session["notice"] = "Advisory sync started. Refresh in a few minutes."
        return redirect("/")

    @app.route("/<page>")
    def gas_page(page: str):
        key = page.lower()
        if key not in PAGES:
            abort(404)
        email = current_email()
        if key == "access" and not auth.is_admin(email):
            return blank_page()
        return Response(render_gas(PAGES[key], auth.is_admin(email)), mimetype="text/html")

    @app.get("/registry")
    def registry_proxy():
        target = registry.resolve(request.args.get("path") or "", request.args.get("u") or "")
        if not target:
            return Response("Missing or invalid registry path.", status=400, mimetype="text/plain")
        try:
            code, content_type, body = registry.fetch(target)
        except RuntimeError as exc:
            return Response(str(exc), status=500, mimetype="text/plain")
        if code < 200 or code >= 300:
            return Response(body, status=code, mimetype=content_type or "text/plain")
        lowered = content_type.lower()
        if "html" in lowered or "xml" in lowered or target.endswith("/"):
            text = body.decode("utf-8", errors="replace")
            rewritten = registry.rewrite_html(text, target if target.endswith("/") else target + "/")
            page = (
                "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'/>"
                "<title>Lightwell Registry</title>"
                "<link rel='stylesheet' href='/static/dashboard.css'/></head><body><main>"
                f"<p><a href='/browser'>← Catalog Browser</a></p><p class='sub'>{html.escape(target)}</p>"
                f"<div class='panel'>{rewritten}</div></main></body></html>"
            )
            return Response(page, mimetype="text/html")
        name = target.rstrip("/").rsplit("/", 1)[-1] or "download"
        return Response(
            body,
            mimetype=content_type or "application/octet-stream",
            headers={"Content-Disposition": f"attachment; filename=\"{name}\""},
        )

    @app.post("/rpc/<name>")
    def rpc(name: str):
        email = current_email()
        if not auth.is_approved(folder, email):
            return jsonify({"ok": False, "error": "You do not have access to this app."})
        payload = request.get_json(silent=True)
        if payload is None:
            payload = {}
        if name in {"apiAccessAdd", "apiAccessRemove"} and isinstance(payload, str):
            argument = payload
        elif name in {"apiAccessAdd", "apiAccessRemove"}:
            argument = payload if isinstance(payload, str) else ""
        else:
            argument = payload if isinstance(payload, dict) else {}
        try:
            if name in {"apiAccessAdd", "apiAccessRemove"}:
                result = dispatch(name, argument, email)
            else:
                result = dispatch(name, argument if isinstance(argument, dict) else {}, email)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)})
        return jsonify(result)

    return app


app = create_app()
