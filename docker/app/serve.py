"""Run the scheduler and the web server in one container."""

from __future__ import annotations

import os
import signal
import subprocess
import sys

GRACEFUL_SECONDS = 30


def process_commands() -> list[list[str]]:
    port = (os.environ.get("PORT") or "8080").strip() or "8080"
    return [
        [sys.executable, "-m", "app.scheduler"],
        [
            "gunicorn",
            "-b",
            f"0.0.0.0:{port}",
            "-w",
            "2",
            "--timeout",
            "180",
            "app.server:app",
        ],
    ]


def _stop(procs: list[subprocess.Popen[bytes]]) -> None:
    for proc in procs:
        if proc.poll() is None:
            proc.terminate()
    for proc in procs:
        try:
            proc.wait(timeout=GRACEFUL_SECONDS)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def main() -> None:
    procs = [subprocess.Popen(command, start_new_session=True) for command in process_commands()]
    wanted = {proc.pid for proc in procs}
    stopping = False

    def shutdown(status: int) -> None:
        nonlocal stopping
        if stopping:
            return
        stopping = True
        _stop(procs)
        raise SystemExit(status)

    signal.signal(signal.SIGTERM, lambda *_: shutdown(0))
    signal.signal(signal.SIGINT, lambda *_: shutdown(0))

    while True:
        try:
            pid, status = os.wait()
        except InterruptedError:
            continue
        except ChildProcessError:
            shutdown(1)
        if pid not in wanted:
            continue
        code = os.waitstatus_to_exitcode(status)
        shutdown(code if code else 1)


if __name__ == "__main__":
    main()
