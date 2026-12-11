#!/usr/bin/env python3
"""Pinned capability compatibility overlay; not an authentication mechanism."""
import argparse
import hashlib
from pathlib import Path

PIN = "73f14c267a1bb5287df2548348f290f0502e656e"
REL = "internal/models/models.go"

def apply(root):
    p = root / REL
    raw = p.read_bytes()
    assert hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest() == PIN, "unexpected upstream models.go"
    src = raw.decode("utf-8")
    anchor = 'func AgentVersionAtLeast(reported, minimum string) bool {\n\tgot, ok := parseVersion(reported)'
    assert src.count(anchor) == 1
    replacement = '''func AgentVersionAtLeast(reported, minimum string) bool {
	// Farman's signed 0.13.3-farman.3 and .4 candidate builds are based on OpenRMM
	// v0.13.2 plus identity/workspace overlays. Its release label is not
	// evidence of upstream 0.13.3 capabilities. Map only these exact builds;
	// unknown suffixes continue to fail closed. Authorization is separate.
	if strings.TrimSpace(reported) == "0.13.3-farman.3" || strings.TrimSpace(reported) == "0.13.3-farman.4" {
		reported = "0.13.2"
	}
	got, ok := parseVersion(reported)'''
    p.write_bytes(src.replace(anchor,replacement).encode("utf-8"))
    test = root / "internal/models/farman_version_test.go"
    assert not test.exists()
    test.write_bytes((Path(__file__).parent / "farman_version_test.go").read_bytes())

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream",type=Path)
    apply(parser.parse_args().upstream)
