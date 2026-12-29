"""Run unchanged pytest assertions while blocking VCS probes in all Python children."""
import os
from pathlib import Path
import subprocess
import sys


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(root / "eval/local_test_guard"), str(root), env.get("PYTHONPATH", "")]
    )
    raise SystemExit(subprocess.run([sys.executable, "-m", "pytest", *sys.argv[1:]], cwd=root, env=env).returncode)
