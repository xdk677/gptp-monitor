import os
import subprocess
import sys

def test_start_and_close_offscreen():
    p = subprocess.run([sys.executable, "-m", "gptp_monitor.gui", "--offscreen", "--smoke-ui"],
                       capture_output=True, timeout=40, env=dict(os.environ,QT_QPA_PLATFORM='offscreen'))
    assert p.returncode==0,p.stderr.decode(errors="replace")
