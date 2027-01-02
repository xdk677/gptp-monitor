"""Reproduce this Windows x64 folder build from a fresh checkout."""
from pathlib import Path
import os,sys,subprocess
os.chdir(Path(__file__).resolve().parent)
if os.name!="nt":raise SystemExit("Use Windows x64 with Python 3.12")
target=Path("dist")/'GPTPSyncMonitor'
if target.exists():raise SystemExit("Move the previous dist folder before rebuilding")
subprocess.run([sys.executable]+['-m', 'PyInstaller', '--log-level', 'WARN', '--noupx', '--noconfirm', '--onedir', '--name', 'GPTPSyncMonitor', '--specpath', '.', '--exclude-module', 'scipy', '--exclude-module', 'pytest', '--exclude-module', 'matplotlib', '--exclude-module', 'setuptools.tests', '--windowed', '--paths', 'src', '--collect-all', 'scapy', '--version-file', 'packaging/version_info.txt', '--exclude-module', 'numpy', 'packaging/launch_gui.py'],check=True)
subprocess.run([str(target/'GPTPSyncMonitor.exe')]+['--offscreen', '--smoke-ui'],check=True,timeout=90,env=dict(os.environ,QT_QPA_PLATFORM="offscreen"))
print("Build and startup check passed",target)
