"""Generic release verification primitives."""
import base64,hashlib,re,subprocess
from pathlib import Path

EXPECTED = {
    f"rmm-{kind}-{os}-{arch}" + (".exe" if os == "windows" else "")
    for kind in ("agent", "remote")
    for os in ("windows", "linux", "darwin")
    for arch in ("amd64", "arm64")
} | {
    f"rmm-remote-darwin-{arch}{suffix}.app.tar.gz"
    for arch in ("amd64", "arm64") for suffix in ("", ".adhoc")
}
META = {"install.sh", "install.ps1", "uninstall.sh", "SBOM.spdx.json"}

def sha(path, algorithm="sha256"):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()

def checked_file(root, name):
    path = root / name
    if path.is_symlink() or not path.is_file():
        raise ValueError("missing or unsafe file: " + name)
    return path

def read_manifest(root):
    rows = {}
    for line in checked_file(root, "SHA256SUMS").read_text("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        if not match or match[2] in rows:
            raise ValueError("invalid manifest")
        rows[match[2]] = match[1]
    for name, expected in rows.items():
        if sha(checked_file(root, name)) != expected:
            raise ValueError("checksum mismatch: " + name)
    return rows

def verify_ed(openssl, work, artifact, pubkey, expect=True):
    version, encoded = checked_file(artifact.parent, artifact.name + ".sig").read_text("ascii").split()
    if version != "rmm-ed25519-sha256-v1":
        raise ValueError("signature format")
    raw, sig = work / "digest", work / "sig"
    raw.write_bytes(bytes.fromhex(sha(artifact)))
    sig.write_bytes(base64.b64decode(encoded, validate=True))
    result = subprocess.run([openssl, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(pubkey), "-in", str(raw), "-sigfile", str(sig)], capture_output=True, timeout=60)
    if (result.returncode == 0) != expect:
        raise ValueError("unexpected Ed25519 verification result: " + artifact.name)
