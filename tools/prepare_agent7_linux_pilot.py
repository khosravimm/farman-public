#!/usr/bin/env python3
"""Build a narrow Linux AMD64 pilot from one immutable public native CI artifact."""
import argparse, hashlib, json, shutil, pathlib, sys
from pathlib import Path
from release_common import checked_file, read_manifest, sha
RUN=49346470912
JOB=151855573003
ARTIFACT=16785538642
ARCHIVE_SHA="c2c07a097c433c56bf0f60dbd12548ba479179c555ac87b99184cd4d4c063df9"
SOURCE="c1acde2f600206f291ab4f2baafbd5533ad927fc"
TREE="17bd524a81fd79b5ee2b469d3207860f402921e3"
ENGINEERING="99f214a0b96221a365dde6cf23e206729b529c69"
VERSION="0.13.3-farman.7"
INPUT_MANIFEST="ad70d49e2a1b59a29c29642c728ec80215349b4fc765b374db86dabc14e2bab7"
BINARIES={"rmm-agent-linux-amd64":"94ccfa7f9aa37c2fd27008502ba574db02285346aea22931fe5528b552277549","rmm-remote-linux-amd64":"4844ab6dcc918ce6325a60d38cf358d9cbe69928d93a3c16954d4f21b11db80b"}
def require(ok,msg):
    if not ok: raise ValueError(msg)
def prepare(src,out):
    require(not out.exists(),"pilot destination already exists")
    require(sha(checked_file(src,"SHA256SUMS"))==INPUT_MANIFEST,"source manifest identity")
    rows=read_manifest(src)
    require(set(rows)=={"SOURCE-COMMIT","PRODUCT-TREE","VERSION","NATIVE-EXECUTION","NATIVE-SIDECAR-VERSION","rmm-agent-linux-amd64","rmm-agent-linux-arm64","rmm-remote-linux-amd64","rmm-remote-linux-arm64"},"source inventory")
    for n,v in {"SOURCE-COMMIT":SOURCE,"PRODUCT-TREE":TREE,"VERSION":VERSION,"NATIVE-EXECUTION":"linux/amd64","NATIVE-SIDECAR-VERSION":"0.19.0"}.items():
        require(checked_file(src,n).read_text().strip()==v,"source identity "+n)
    for n,h in BINARIES.items(): require(rows[n]==h,"binary identity "+n)
    out.mkdir(mode=0o700)
    for n in BINARIES:
        shutil.copyfile(checked_file(src,n),out/n)
        (out/n).chmod(0o755)
    meta={"status":"LINUX_PILOT_CANDIDATE","version":VERSION,"platform":"linux/amd64","source_commit":SOURCE,"engineering_revision":ENGINEERING,"product_tree":TREE,"candidate_run":RUN,"native_job_id":JOB,"artifact_id":ARTIFACT,"artifact_sha256":ARCHIVE_SHA,"agent_sha256":BINARIES["rmm-agent-linux-amd64"],"sidecar_sha256":BINARIES["rmm-remote-linux-amd64"],"native_macos_acceptance":False,"global_release":False,"deployment_authorized":False}
    (out/"FARMAN-PILOT.json").write_text(json.dumps(meta,sort_keys=True,indent=2)+"\n")
    names=set(BINARIES)|{"FARMAN-PILOT.json"}
    (out/"SHA256SUMS").write_text("".join(sha(out/n)+"  "+n+"\n" for n in sorted(names)),encoding="ascii")
    require(set(read_manifest(out))==names,"pilot inventory")
    print("PILOT_MANIFEST_SHA256",sha(out/"SHA256SUMS"))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("source",type=Path);p.add_argument("output",type=Path)
    a=p.parse_args();prepare(a.source,a.output)
