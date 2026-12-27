"""Set up and start Tripwire on this computer: `python start.py`.

Works on Windows, macOS and Linux. Needs Python 3.11+ and Node.js 20.19+. The first start installs
dependencies and can take a few minutes; later starts are quick. Press Ctrl+C to stop.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BACKEND, FRONTEND = ROOT / "backend", ROOT / "frontend"
VENV = BACKEND / ".venv"
PYTHON = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def fail(message: str) -> None:
    sys.exit(f"\n{message}")


def run(command: list[str], folder: Path) -> None:
    if subprocess.run(command, cwd=folder).returncode:
        fail(f"This step failed: {' '.join(map(str, command))}")


def port_busy(port: int) -> bool:
    with socket.socket() as probe:
        return probe.connect_ex(("127.0.0.1", port)) == 0


def stale(marker: Path, source: Path) -> bool:
    return not marker.exists() or marker.stat().st_mtime < source.stat().st_mtime


def main() -> None:
    if sys.version_info < (3, 11):
        fail(f"Python 3.11 or newer is needed. This is {sys.version.split()[0]}.")
    npm = shutil.which("npm")
    if npm is None:
        fail("Node.js was not found. Install version 20.19 or newer from https://nodejs.org and try again.")
    for port, name in ((8000, "server"), (5173, "web app")):
        if port_busy(port):
            fail(f"Port {port} is in use, and the {name} needs it. Stop the other program and try again.")

    if not PYTHON.exists():
        print("Creating a Python environment...")
        run([sys.executable, "-m", "venv", str(VENV)], BACKEND)
    marker = VENV / ".installed"
    if stale(marker, BACKEND / "requirements.txt"):
        print("Installing the server's packages...")
        run([str(PYTHON), "-m", "pip", "install", "-q", "--disable-pip-version-check", "-r", "requirements.txt"], BACKEND)
        marker.touch()
    if stale(FRONTEND / "node_modules" / ".package-lock.json", FRONTEND / "package-lock.json"):
        print("Installing the web app's packages...")
        run([npm, "ci", "--no-fund", "--no-audit"], FRONTEND)
        (FRONTEND / "node_modules" / ".package-lock.json").touch()

    print("Preparing the database...")
    run([str(PYTHON), "-m", "alembic", "upgrade", "head"], BACKEND)
    run([str(PYTHON), "-m", "scripts.seed"], BACKEND)

    print("\nStarting...")
    vite = FRONTEND / "node_modules" / "vite" / "bin" / "vite.js"
    server = subprocess.Popen([str(PYTHON), "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"], cwd=BACKEND)
    web = subprocess.Popen([shutil.which("node") or "node", str(vite), "--host", "127.0.0.1"], cwd=FRONTEND)
    try:
        for _ in range(120):
            if server.poll() is not None or web.poll() is not None:
                fail("Tripwire stopped while starting. The reason is printed above.")
            try:
                if urllib.request.urlopen("http://127.0.0.1:8000/health/ready", timeout=2).status == 200 and port_busy(5173):
                    break
            except (urllib.error.URLError, OSError):
                pass
            time.sleep(0.5)
        else:
            fail("Tripwire did not become ready within a minute.")
        print("\nTripwire is running at http://127.0.0.1:5173 (press Ctrl+C to stop)")
        print("API documentation: http://127.0.0.1:8000/docs\n")
        if "--no-browser" not in sys.argv:
            webbrowser.open("http://127.0.0.1:5173")
        while server.poll() is None and web.poll() is None:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        for process in (web, server):
            process.terminate()
        for process in (web, server):
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()


if __name__ == "__main__":
    main()
