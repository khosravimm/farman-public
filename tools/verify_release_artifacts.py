#!/usr/bin/env python3
"""Verify an owner-signed Farman release before building or publishing an image.
Public keys must be supplied from an independently trusted operator source.
Never signs, changes endpoint trust, or deploys. No lab specimens accepted.
"""
import argparse
import base64
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

from release_common import EXPECTED, META, checked_file, read_manifest, sha, verify_ed

def verify_release(root, edpub, ecpub, version, openssl="openssl"):
    root, edpub, ecpub = map(Path, (root, edpub, ecpub))
    if root.is_symlink() or not root.is_dir():
        raise ValueError("release directory required")
    # Require explicit and independently selected keys, not trust-on-first-use.
    if edpub.resolve().is_relative_to(root.resolve()) or ecpub.resolve().is_relative_to(root.resolve()):
        raise ValueError("trusted public keys must be outside release payload")
    if not edpub.is_file() or not ecpub.is_file():
        raise ValueError("both trusted public keys are required")
    with tempfile.TemporaryDirectory(prefix="farman-release-verify-") as temp:
        work = Path(temp)
        # Authenticate the manifest before treating any of its entries as trusted.
        verify_ed(openssl, work, checked_file(root, "SHA256SUMS"), edpub)
        p256 = checked_file(root, "SHA256SUMS.p256.sig")
        marker, encoded = p256.read_text("ascii").split()
        if marker != "rmm-ecdsa-p256-sha256-v1":
            raise ValueError("wrong P-256 signature format")
        signature = work / "manifest.p256.sig"
        signature.write_bytes(base64.b64decode(encoded, validate=True))
        result = subprocess.run([openssl, "dgst", "-sha256", "-verify", str(ecpub),
            "-signature", str(signature), str(root / "SHA256SUMS")],
            capture_output=True, timeout=60)
        if result.returncode != 0:
            raise ValueError("P-256 manifest verification failed")
        rows = read_manifest(root)
        required = EXPECTED | META | {"FARMAN-RELEASE.json", "LICENSE", "THIRD_PARTY_NOTICES"}
        if not required <= set(rows):
            raise ValueError("incomplete release payload")
        # No stale or unmanifested executable can survive an image overlay.
        signature_names = {n+".sig" for n in EXPECTED} | {"SHA256SUMS", "SHA256SUMS.sig", "SHA256SUMS.p256.sig"}
        if set(rows) & signature_names:
            raise ValueError("manifest must describe payload only")
        if {p.name for p in root.iterdir()} != set(rows) | signature_names:
            raise ValueError("unmanifested or missing release files")
        for name in EXPECTED:
            verify_ed(openssl, work, checked_file(root, name), edpub)
        metadata = json.loads(checked_file(root, "FARMAN-RELEASE.json").read_text("utf-8"))
        if metadata.get("status") != "RELEASE_CANDIDATE" or metadata.get("version") != version:
            raise ValueError("lab specimen or unexpected release version")
        agents = {n for n in EXPECTED if n.startswith("rmm-agent-")}
        if metadata.get("agent_versions") != {n:version for n in agents}:
            raise ValueError("mixed or incomplete agent version inventory")
        sbom = json.loads(checked_file(root, "SBOM.spdx.json").read_text("utf-8"))
        if not str(sbom.get("spdxVersion","")).startswith("SPDX-") or not sbom.get("packages"):
            raise ValueError("dependency SBOM required, file inventory alone is insufficient")
        # Metadata is a signed assertion, not proof of native runtime/sidecar acceptance.
        return {"status":"PASS_SIGNATURE_AND_COMPLETENESS_ONLY","version":version,
            "manifest_sha256":sha(root / "SHA256SUMS"),"payload_files":len(rows),
            "artifact_signatures":len(EXPECTED),"live_deployment":False}

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("release")
    p.add_argument("--ed25519-public", required=True)
    p.add_argument("--p256-public", required=True)
    p.add_argument("--version", required=True)
    args = p.parse_args()
    print(json.dumps(verify_release(args.release,args.ed25519_public,args.p256_public,args.version),indent=2))
