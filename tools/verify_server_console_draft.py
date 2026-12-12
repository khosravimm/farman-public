#!/usr/bin/env python3
"""Verify the bounded server/console distribution package; never execute it."""
import argparse, base64, hashlib, json, os, pathlib, re, subprocess, tarfile, tempfile

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()
def regular(root, name):
    p=root/name
    if not p.is_file() or p.is_symlink():raise ValueError("missing/nonregular "+name)
    return p
def verify(root, commit, tree, digest, signed=False):
    if root.is_symlink() or not root.is_dir():raise ValueError("release directory required")
    if not re.fullmatch(r"[0-9a-f]{40}",commit) or not re.fullmatch(r"[0-9a-f]{40}",tree) or not re.fullmatch(r"[0-9a-f]{64}",digest):
        raise ValueError("invalid expected identity")
    names={"RELEASE.json","farman-server-console.tar.gz","SHA256SUMS"}
    if signed:names|={"SHA256SUMS.sig","SHA256SUMS.p256.sig"}
    if {p.name for p in root.iterdir()}!=names:raise ValueError("unexpected payload")
    for n in names:regular(root,n)
    m=root/"SHA256SUMS"
    if sha(m)!=digest:raise ValueError("unreviewed manifest")
    expected={n:sha(root/n) for n in ("RELEASE.json","farman-server-console.tar.gz")}
    rows=m.read_text("ascii").splitlines()
    if rows!=[expected[n]+"  "+n for n in ("RELEASE.json","farman-server-console.tar.gz")]:raise ValueError("manifest mismatch")
    meta=json.loads((root/"RELEASE.json").read_text())
    if meta["public_commit"]!=commit or meta["product_tree"]!=tree or meta["version"]!="0.13.3-farman.server-console."+commit[:12] or meta["scope"]!="server-console-linux-amd64" or meta["agent_update_feed"] is not False or meta["deployment_authorized"] is not False or meta["status"]!="UNSIGNED_CANDIDATE":
        raise ValueError("release metadata mismatch")
    seen=set()
    with tarfile.open(root/"farman-server-console.tar.gz","r:gz") as t:
        for member in t:
            p=pathlib.PurePosixPath(member.name)
            if p.is_absolute() or ".." in p.parts or not (member.isfile() or member.isdir()):
                raise ValueError("unsafe archive entry")
            if member.isdir():continue
            n=str(p)
            if n in seen:raise ValueError("duplicate archive entry")
            if n not in {"rmm-server","LICENSE","THIRD_PARTY_NOTICES","server-build-info.txt"} and not n.startswith("console/"):
                raise ValueError("unexpected archive payload")
            seen.add(n)
    if not {"rmm-server","LICENSE","THIRD_PARTY_NOTICES","server-build-info.txt","console/index.html"}<=seen:
        raise ValueError("incomplete server-console package")
    if signed:
        with tempfile.TemporaryDirectory() as d:
            w=pathlib.Path(d)
            raw=base64.b64decode(os.environ["RMM_UPDATE_PUBLIC_KEY"],validate=True)
            if len(raw)!=32:raise ValueError("invalid pinned Ed25519 public key")
            (w/"ed.der").write_bytes(bytes.fromhex("302a300506032b6570032100")+raw)
            (w/"ec.der").write_bytes(base64.b64decode(os.environ["RMM_MANIFEST_PUBLIC_KEY"],validate=True))
            for k in ("ed","ec"):
                subprocess.run(["openssl","pkey","-pubin","-inform","DER","-in",str(w/(k+".der")),"-pubout","-out",str(w/(k+".pem"))],check=True)
            for k,suffix,marker in (("ed",".sig","rmm-ed25519-sha256-v1"),("ec",".p256.sig","rmm-ecdsa-p256-sha256-v1")):
                tag,enc=(root/("SHA256SUMS"+suffix)).read_text("ascii").split()
                if tag!=marker:raise ValueError("signature marker")
                (w/(k+".sig")).write_bytes(base64.b64decode(enc,validate=True))
            (w/"digest").write_bytes(bytes.fromhex(digest))
            subprocess.run(["openssl","pkeyutl","-verify","-pubin","-inkey",str(w/"ed.pem"),"-rawin","-in",str(w/"digest"),"-sigfile",str(w/"ed.sig")],check=True)
            subprocess.run(["openssl","dgst","-sha256","-verify",str(w/"ec.pem"),"-signature",str(w/"ec.sig"),str(m)],check=True)
    print(json.dumps({"status":"SIGNED_MANIFEST_VERIFIED" if signed else "DRAFT_VERIFIED","files":len(seen),"manifest_sha256":digest,"public_commit":commit,"deployment_authorized":False}))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("root",type=pathlib.Path);p.add_argument("commit");p.add_argument("tree");p.add_argument("digest");p.add_argument("--signed",action="store_true")
    a=p.parse_args();verify(a.root,a.commit,a.tree,a.digest,a.signed)
