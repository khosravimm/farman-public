#!/usr/bin/env python3
"""Verify pilot-only signatures; never accepts a pilot as a complete release."""
import argparse,base64,subprocess,tempfile
from pathlib import Path
from release_common import checked_file,read_manifest,sha,verify_ed
from prepare_agent7_linux_pilot import BINARIES,require
DIGEST="3353d9039600488a27a14fb97fd63f38154ff9e76678e8546582664804ab3047"
def verify(root,ed,ec):
    require(not root.is_symlink() and root.is_dir(),"pilot root")
    require(ed.is_file() and ec.is_file() and not ed.resolve().is_relative_to(root.resolve()) and not ec.resolve().is_relative_to(root.resolve()),"trusted public keys outside payload required")
    names=set(BINARIES)|{"FARMAN-PILOT.json"}
    sigs={n+".sig" for n in BINARIES}|{"SHA256SUMS","SHA256SUMS.sig","SHA256SUMS.p256.sig"}
    require({p.name for p in root.iterdir()}==names|sigs,"pilot inventory")
    require(sha(checked_file(root,"SHA256SUMS"))==DIGEST,"reviewed manifest mismatch")
    with tempfile.TemporaryDirectory() as d:
        work=Path(d)
        verify_ed("openssl",work,checked_file(root,"SHA256SUMS"),ed)
        marker,value=checked_file(root,"SHA256SUMS.p256.sig").read_text("ascii").split()
        require(marker=="rmm-ecdsa-p256-sha256-v1","P256 signature marker")
        sig=work/"p256.sig";sig.write_bytes(base64.b64decode(value,validate=True))
        subprocess.run(["openssl","dgst","-sha256","-verify",str(ec),"-signature",str(sig),str(root/"SHA256SUMS")],check=True,capture_output=True,timeout=60)
        rows=read_manifest(root);require(set(rows)==names,"manifest inventory")
        for n,h in BINARIES.items():
            require(rows[n]==h,"reviewed binary mismatch")
            verify_ed("openssl",work,checked_file(root,n),ed)
    print("LINUX_PILOT_SIGNATURES_VERIFIED_ONLY",DIGEST)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("root",type=Path);p.add_argument("ed",type=Path);p.add_argument("ec",type=Path)
    a=p.parse_args();verify(a.root,a.ed,a.ec)
