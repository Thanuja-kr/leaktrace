"""Optional PyInstaller launcher, kept in dist/ beside the existing V1 installation."""
import ctypes
from pathlib import Path
import subprocess
import sys


def main():
    root = Path(sys.executable).resolve().parents[1]
    entry = root / "LeakTrace_Desktop.py"
    for folder in (".venv312", ".venv-demo", ".venv"):
        env = root / folder
        python = env / "Scripts/pythonw.exe"
        if not python.is_file() or "msys" in (env / "pyvenv.cfg").read_text().lower():
            continue
        if subprocess.call([python, entry, "--check"], cwd=root) == 0:
            subprocess.Popen([python, entry], cwd=root)
            return
    ctypes.windll.user32.MessageBoxW(0, "Keep this launcher in dist and run Setup_LeakTrace.bat.", "LeakTrace", 16)


if __name__ == "__main__":
    main()
