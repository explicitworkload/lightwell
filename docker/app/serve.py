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


def _is_scheduler(command: list[str]) -> bool:
    return "app.scheduler" in command


def main() -> None:
    running = [
        (command, subprocess.Popen(command, start_new_session=True))
        for command in process_commands()
    ]
    wanted = {proc.pid for _, proc in running}
    stopping = False

    def shutdown(status: int) -> None:
        nonlocal stopping
        if stopping:
            return
        stopping = True
        _stop([proc for _, proc in running])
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
        index = next(i for i, (_, proc) in enumerate(running) if proc.pid == pid)
        command, _proc = running[index]
        if _is_scheduler(command):
            print(f"scheduler exited ({code}); starting it again", flush=True)
            proc = subprocess.Popen(command, start_new_session=True)
            running[index] = (command, proc)
            wanted.discard(pid)
            wanted.add(proc.pid)
            continue
        shutdown(code if code else 1)


if __name__ == "__main__":
    main()
