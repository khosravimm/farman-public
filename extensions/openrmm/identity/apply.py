#!/usr/bin/env python3
"""Add read-only agent-process identity to the existing system query.
No new query, shell, permission, credential or approval mechanism.
"""
import argparse
import hashlib
from pathlib import Path

PIN = "088cc5f778f30e14749cd42d8ef3d958602acc0a"
REL = "cmd/agent/devicequery.go"

def apply(root):
    root = Path(root)
    path = root / REL
    raw = path.read_bytes()
    sha = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
    if sha != PIN:
        raise ValueError("Unexpected upstream devicequery.go")
    src = raw.decode("utf-8")
    old = '"pending_reboot": pending, "agent_version": agentVersion,'
    if src.count(old) != 1:
        raise ValueError("Unexpected querySystem anchor")
    new = old + '\n\t\t"execution_identity": farmanExecutionIdentity(),'
    files = sorted(Path(__file__).parent.glob("farman_identity*.go"))
    if len(files) != 4 or any((path.parent / f.name).exists() for f in files):
        raise ValueError("Expected four new identity files in a fresh checkout")
    path.write_bytes(src.replace(old, new).encode("utf-8"))
    for file in files:
        (path.parent / file.name).write_bytes(file.read_bytes())
    print("Applied read-only Farman execution identity")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("upstream", type=Path)
    apply(p.parse_args().upstream)
