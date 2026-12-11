#!/usr/bin/env python3
"""Apply Farman product branding to the pinned upstream console.
Preserve upstream licensing, auth/storage/protocol identifiers and support attribution.
Run against a fresh checkout; refuse unexpected source contents.
"""
import argparse
import hashlib
from pathlib import Path

PINNED = {
    "openrmm/index.html": "4ed95d93ecbce4240125b1f8ecd0a12240eb10bd",
    "openrmm/src/app.jsx": "c743ca8d7a6aa406223f296a7a5226fb06ca4098",
    "openrmm/tests/i18n-scan.mjs": "23aced33cfb9fc04092de5126839cea8e11df6f6",
    "openrmm/src/screens-devices.jsx": "c48e43e7ddd13448d8fc9e86a18a99f001b37971",
}
BRAND = "فرمان | Farman"
ASSET = "openrmm/assets/farman-mark.svg"
MARK = '''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="Farman">
  <rect width="64" height="64" rx="14" fill="#152d43"/>
  <path d="M17 19h30v7H24v9h19v7H24v10h-7z" fill="#fff"/>
  <path d="M47 19h6v7h-6z" fill="#42c7ad"/>
</svg>
'''

def blob_sha(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()

def exact(text, old, new, count=1):
    if text.count(old) != count:
        raise ValueError(f"Unexpected occurrences: {old!r}")
    return text.replace(old, new)

def transform(root):
    root = Path(root)
    originals = {}
    for rel, sha in PINNED.items():
        data = (root / rel).read_bytes()
        if blob_sha(data) != sha:
            raise ValueError(f"Unexpected upstream blob: {rel}")
        originals[rel] = data.decode("utf-8")
    if (root / ASSET).exists():
        raise ValueError("Farman asset already exists; use a fresh checkout")
    html = exact(originals["openrmm/index.html"], "<title>OpenRMM · Console</title>", f"<title>{BRAND} · Console</title>")
    html = exact(html, 'type="image/png" href="__OPENRMM_BASE_PATH__assets/logo_open_rmm_edit3.png"', 'type="image/svg+xml" href="__OPENRMM_BASE_PATH__assets/farman-mark.svg"')
    app = exact(originals["openrmm/src/app.jsx"], ">OpenRMM</div>", f">{BRAND}</div>", 3)
    app = exact(app, "'assets/logo_open_rmm_edit3.png'} alt=\"OpenRMM\"", "'assets/farman-mark.svg'} alt=\"Farman\"")
    # Proper product names are invariant across locales; keep the scanner enabled.
    scanner = exact(originals["openrmm/tests/i18n-scan.mjs"], "\'OpenRMM\', \'MeshCentral\'", f"\'{BRAND}\', \'OpenRMM\', \'MeshCentral\'")
    devices = originals["openrmm/src/screens-devices.jsx"]
    # Keep the search and filter controls within the mobile viewport. A wide
    # table may scroll within its card; do not clip columns or the page.
    devices = exact(devices, 'className="relative flex-1 min-w-[220px]"',
                    'className="relative flex-1 min-w-0 basis-full sm:basis-auto sm:min-w-[220px]"')
    devices = exact(devices, '<Card className="overflow-hidden">\n        <table className="w-full text-left">',
                    '<Card className="max-w-full overflow-x-auto scroll-area">\n        <table className="w-full text-left">')
    return {"openrmm/index.html": html, "openrmm/src/app.jsx": app,
            "openrmm/tests/i18n-scan.mjs": scanner,
            "openrmm/src/screens-devices.jsx": devices, ASSET: MARK}

def apply(root, check_only=False):
    changes = transform(root)
    if not check_only:
        for rel, content in changes.items():
            (Path(root) / rel).write_bytes(content.encode("utf-8"))
    return changes

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for file in apply(args.upstream, args.check):
        print(file)
