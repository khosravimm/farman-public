#!/usr/bin/env python3
"""Assemble and verify an exact-source unsigned versioned Agent candidate; no signing or deployment."""
import json, os, re, shutil, sys, subprocess
from pathlib import Path
from release_common import EXPECTED, META, checked_file, read_manifest, sha

VERSION=os.environ["FARMAN_RELEASE_VERSION"]
if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+-farman\.[0-9]+", VERSION):
    raise ValueError("invalid Farman release version")
SIDECAR_VERSION=os.environ.get("FARMAN_SIDECAR_VERSION","0.19.0")
PLATFORMS=("linux","windows","darwin")
AGENTS={n for n in EXPECTED if n.startswith("rmm-agent-")}
SIDECARS=EXPECTED-AGENTS
REQUIRED=EXPECTED|META|{"LICENSE","THIRD_PARTY_NOTICES","FARMAN-RELEASE.json"}
INFO={"SOURCE-COMMIT","PRODUCT-TREE","VERSION","NATIVE-EXECUTION","NATIVE-SIDECAR-VERSION"}
def require(ok, message):
    if not ok:
        raise ValueError(message)
def git(*args):
    return subprocess.check_output(["git",*args],text=True).strip()
def verify_lineage(commit,tree):
    require(re.fullmatch("[0-9a-f]{40}",commit) and re.fullmatch("[0-9a-f]{40}",tree),"invalid source identity")
    source=json.loads(Path("SOURCE.json").read_text("utf-8"))
    require(git("rev-parse","HEAD")==commit and git("rev-parse","HEAD:product")==tree and source["product_tree"]==tree,"source lineage mismatch")
    return source
def assemble(downloaded,output):
    downloaded,output=map(Path,(downloaded,output))
    commit=os.environ["GITHUB_SHA"]; run=os.environ["GITHUB_RUN_ID"]; tree=git("rev-parse","HEAD:product")
    source=verify_lineage(commit,tree)
    require(run.isdigit(),"invalid run ID")
    require(not output.exists() and not output.is_symlink(),f"release output path already exists: {output}")
    expected={"agent-platform-"+p for p in PLATFORMS}
    actual={p.name for p in downloaded.iterdir()}
    require(actual==expected,f"unexpected platform set: missing={sorted(expected-actual)}, extra={sorted(actual-expected)}")
    files={}; native=[]
    for platform in PLATFORMS:
        root=downloaded/("agent-platform-"+platform)
        payload={n for n in EXPECTED if "-"+platform+"-" in n}
        rows=read_manifest(root)
        require(not root.is_symlink() and set(rows)==payload|INFO and {p.name for p in root.iterdir()}==set(rows)|{"SHA256SUMS"},"unexpected platform inventory")
        for name,value in (("SOURCE-COMMIT",commit),("PRODUCT-TREE",tree),("VERSION",VERSION),("NATIVE-SIDECAR-VERSION",SIDECAR_VERSION)):
            require(checked_file(root,name).read_text("utf-8").strip()==value,"platform metadata mismatch: "+name)
        native_id=checked_file(root,"NATIVE-EXECUTION").read_text("utf-8").strip()
        require(native_id in {platform+"/amd64",platform+"/arm64"},"invalid native target")
        native.append(native_id.replace("/","-"))
        for name in payload:
            require(name not in files,"duplicate target")
            files[name]=checked_file(root,name)
    require(set(files)==EXPECTED,"incomplete platform payload")
    output.mkdir()
    for name,p in files.items():
        shutil.copyfile(p,output/name)
        require(sha(p)==sha(output/name),"copy mismatch")
    for name in META-{"SBOM.spdx.json"}:
        shutil.copyfile(checked_file(Path("product/deploy/public"),name),output/name)
    for name in ("LICENSE","THIRD_PARTY_NOTICES"):
        shutil.copyfile(checked_file(Path("product"),name),output/name)
    for name in ("install.sh","uninstall.sh"):
        (output/name).chmod(0o755)
    all_targets={p+"-"+a for p in PLATFORMS for a in ("amd64","arm64")}
    data={"status":"RELEASE_CANDIDATE","version":VERSION,"source_commit":commit,"engineering_revision":source["engineering_revision"],"product_tree":tree,"candidate_run":int(run),"agent_versions":{n:VERSION for n in sorted(AGENTS)},"agent_sha256":{n:sha(output/n) for n in sorted(AGENTS)},"sidecar_sha256":{n:sha(output/n) for n in sorted(SIDECARS)},"native_agent_acceptance":sorted(native),"cross_compile_only":sorted(all_targets-set(native)),"sidecar_compatibility":"native version and macOS ad-hoc code signature checks only; operational compatibility pending","deployment_authorized":False}
    (output/"FARMAN-RELEASE.json").write_text(json.dumps(data,indent=2)+"\n","utf-8")
def verify(root,commit,tree,run,manifest):
    root=Path(root)
    require(not root.is_symlink() and root.is_dir(),"release root")
    require({p.name for p in root.iterdir()}==REQUIRED|{"SHA256SUMS"},"unexpected release inventory")
    require(re.fullmatch("[0-9a-f]{64}",manifest) and sha(checked_file(root,"SHA256SUMS"))==manifest,"manifest identity mismatch")
    rows=read_manifest(root)
    require(set(rows)==REQUIRED,"incomplete manifest")
    source=verify_lineage(commit,tree)
    meta=json.loads(checked_file(root,"FARMAN-RELEASE.json").read_text("utf-8"))
    require(meta["status"]=="RELEASE_CANDIDATE" and meta["version"]==VERSION and meta["deployment_authorized"] is False,"invalid release state")
    require(meta["source_commit"]==commit and meta["product_tree"]==tree and meta["engineering_revision"]==source["engineering_revision"] and meta["candidate_run"]==int(run),"release lineage mismatch")
    require(meta["agent_versions"]=={n:VERSION for n in AGENTS} and meta["agent_sha256"]=={n:rows[n] for n in AGENTS} and meta["sidecar_sha256"]=={n:rows[n] for n in SIDECARS},"payload metadata mismatch")
    native=meta["native_agent_acceptance"]; cross=meta["cross_compile_only"]; all_targets={p+"-"+a for p in PLATFORMS for a in ("amd64","arm64")}
    require(len(native)==3 and len(cross)==3 and set(native)|set(cross)==all_targets and not set(native)&set(cross) and {n.rsplit("-",1)[0] for n in native}==set(PLATFORMS),"native coverage mismatch")
    sbom=json.loads(checked_file(root,"SBOM.spdx.json").read_text("utf-8"))
    require(str(sbom.get("spdxVersion","")).startswith("SPDX-") and sbom.get("packages"),"dependency SBOM required")
    print("UNSIGNED_DRAFT_VERIFIED",manifest)
def finish(root):
    root=Path(root)
    require({p.name for p in root.iterdir()}==REQUIRED,"incomplete unsigned payload")
    (root/"SHA256SUMS").write_text("".join(sha(checked_file(root,n))+"  "+n+"\n" for n in sorted(REQUIRED)),"ascii")
    verify(root,os.environ["GITHUB_SHA"],git("rev-parse","HEAD:product"),os.environ["GITHUB_RUN_ID"],sha(root/"SHA256SUMS"))
if __name__=="__main__":
    commands={"assemble":assemble,"finish":finish,"verify":verify}
    commands[sys.argv[1]](*sys.argv[2:])
