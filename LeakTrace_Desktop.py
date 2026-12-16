"""LeakTrace Windows desktop entry point. Run with the project CPython environment."""

import ctypes
import json
import os
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
import urllib.request
from pathlib import Path
from tkinter import messagebox

ROOT = Path(__file__).resolve().parent
ICON = ROOT / "frontend/assets/LeakTrace.ico"
URL = "http://127.0.0.1:8000"
os.chdir(ROOT)


def ready():
    try:
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with client.open(URL + "/health", timeout=1) as response:
            data = json.load(response)
            return data.get("service") == "LeakTrace" and data.get("status") == "ok"
    except (OSError, ValueError, AttributeError):
        return False


def dependencies():
    if "msys" in sys.base_prefix.lower() or sys.platform != "win32":
        raise RuntimeError("Use Windows CPython in .venv312 or .venv-demo.")
    import uvicorn

    from src.services.main import app

    return uvicorn, app


def browser():
    for suffix in (
        "Microsoft/Edge/Application/msedge.exe",
        "Google/Chrome/Application/chrome.exe",
    ):
        for key in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
            path = Path(os.environ.get(key, "C:/Program Files")) / suffix
            if path.is_file():
                return path
    raise RuntimeError("Install Microsoft Edge or Chrome to open the desktop window.")


def launch():
    lock = ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\LeakTraceDesktopV1")
    if not lock or ctypes.windll.kernel32.GetLastError() == 183:
        messagebox.showinfo("LeakTrace", "LeakTrace is already opening or running.")
        return
    splash = tk.Tk()
    splash.overrideredirect(True)
    splash.configure(bg="#0b182c")
    splash.geometry(
        f"450x235+{(splash.winfo_screenwidth() - 450) // 2}+{(splash.winfo_screenheight() - 235) // 2}"
    )
    logo = tk.PhotoImage(file=str(ICON.with_suffix(".png")))
    tk.Label(splash, image=logo, bg="#0b182c").pack(pady=(23, 4))
    tk.Label(
        splash,
        text="LeakTrace",
        font=("Segoe UI", 24, "bold"),
        bg="#0b182c",
        fg="#48e6ff",
    ).pack()
    tk.Label(
        splash,
        text="Secure Distribution. Verifiable Attribution.",
        bg="#0b182c",
        fg="white",
    ).pack()
    status = tk.Label(
        splash, text="Checking local services…", bg="#0b182c", fg="#a4bbd9"
    )
    status.pack(pady=13)
    splash.update()
    server = worker = None
    try:
        exe = browser()
        uvicorn, app = dependencies()
        if not ready():
            with socket.socket() as probe:
                probe.settimeout(1)
                if probe.connect_ex(("127.0.0.1", 8000)) == 0:
                    raise RuntimeError(
                        "Port 8000 is busy and LeakTrace did not respond. Check the existing server."
                    )
            status.config(text="Starting local service…")
            splash.update()
            server = uvicorn.Server(
                uvicorn.Config(
                    app, host="127.0.0.1", port=8000, log_config=None, access_log=False
                )
            )
            worker = threading.Thread(target=server.run)
            worker.start()
            until = time.monotonic() + 60
            while not (server.started and ready()):
                if not worker.is_alive() or time.monotonic() >= until:
                    raise RuntimeError(
                        "LeakTrace did not start. Check port 8000 and runtime folder permissions."
                    )
                splash.update()
                time.sleep(0.15)
        status.config(text="Verifying validator readiness…")
        splash.update()
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with client.open(URL + "/api/v2/chain/local", timeout=90) as response:
            if not json.load(response)["quorum"]:
                raise RuntimeError("Validator quorum unavailable")
        status.config(text="Opening workspace…")
        splash.update()
        profile = Path(os.environ["LOCALAPPDATA"]) / "LeakTrace" / "DesktopProfile"
        window = subprocess.Popen(
            [
                str(exe),
                "--app=" + URL + ("/#demo" if os.getenv("LEAKTRACE_DEMO") else ""),
                "--user-data-dir=" + str(profile),
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-mode",
                "--disable-sync",
                "--disable-background-networking",
                "--window-size=1366,900",
            ]
        )
        splash.after(900, splash.withdraw)

        marker = ROOT / "runtime/desktop.active"
        stop = marker.with_suffix(".stop")
        marker.parent.mkdir(exist_ok=True)
        marker.write_text(str(os.getpid()))

        def monitor():
            if stop.exists() and stop.read_text() == str(os.getpid()):

                def close_window(hwnd, _):
                    pid = ctypes.c_ulong()
                    ctypes.windll.user32.GetWindowThreadProcessId(
                        hwnd, ctypes.byref(pid)
                    )
                    if pid.value == window.pid and ctypes.windll.user32.IsWindowVisible(
                        hwnd
                    ):
                        ctypes.windll.user32.PostMessageW(hwnd, 16, 0, 0)
                    return 1

                callback = ctypes.WINFUNCTYPE(
                    ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p
                )
                ctypes.windll.user32.EnumWindows(callback(close_window), 0)
                stop.unlink(missing_ok=True)
            if window.poll() is None:
                splash.after(500, monitor)
            else:
                splash.quit()

        monitor()
        if window.poll() is None:
            splash.mainloop()
        marker.unlink(missing_ok=True)
        if window.returncode:
            raise RuntimeError("The application window closed unexpectedly.")
    finally:
        splash.destroy()
        if server is not None:
            server.should_exit = True
            if worker and worker.is_alive():
                worker.join()


if __name__ == "__main__":
    if "--check" in sys.argv:
        dependencies()
        browser()
    else:
        try:
            launch()
        except Exception as exc:
            messagebox.showerror(
                "LeakTrace startup",
                f"{exc}\n\nRun Setup_LeakTrace.bat to check your environment.",
            )
