#!/usr/bin/env python3
"""Workspace root forwarder for AntiGravity-ForensicGuard scanner."""
import os
import sys
from pathlib import Path

# Resolve any path arguments relative to current directory before chdir
new_argv = []
for i, arg in enumerate(sys.argv):
    if i > 0 and (sys.argv[i-1] in ["--verify-case", "--config"] or Path(arg).exists()):
        new_argv.append(str(Path(arg).resolve()))
    else:
        new_argv.append(arg)
sys.argv = new_argv

pkg_dir = Path(__file__).resolve().parent / "antigravity_forensic_guard"
os.chdir(pkg_dir)
sys.path.insert(0, str(pkg_dir))

from scan import main

if __name__ == "__main__":
    main()
