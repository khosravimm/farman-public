#!/usr/bin/env python3
"""Assemble a six-platform unsigned release draft, never publish or sign."""
import json
import shutil
import sys
from pathlib import Path
from release_common import EXPECTED, META, checked_file, read_manifest, sha
BASE_IMAGE = "ghcr.io/openrmm-project/openrmm-artifacts@sha256:91428e3716063afff19f845ba5dd487e5e8ba5d016927993b342034607b12c53"

RUN=48700518621
VERSION="0.13.3-farman.3"
AGENTS={
"rmm-agent-darwin-amd64":"f5c7861005c1e8672f93f11a3e4c6c0a948f2d2d0fb0f71ed54c851220d6c286",
"rmm-agent-darwin-arm64":"bcb32d78551622e180122bc321a4f93d47d384a738b8c267bb96c8d397cbecb0",
"rmm-agent-linux-arm64":"cda0387f93117cec5dce381ffe2884dcb3f4527ca6f50f1b1f43b74ec7b5bf91",
"rmm-agent-linux-amd64":"e0a9454286909b54c617558ae243fd6fc3c69a0cc230f1bac3f8f232eee0dbef",
"rmm-agent-windows-arm64.exe":"6898ee7bba61b616a03053c44aeef755bea3bbbf6f9623b485f8a2abd6979d75",
"rmm-agent-windows-amd64.exe":"1226f275dd3100563a17afbe173a8d4a86646633bc6d7f9a31817b72557ba500",
}
def assemble(base, downloaded, output):
    base, downloaded, output=map(Path,(base,downloaded,output))
    if output.exists():
        raise ValueError("output already exists")
    rows=read_manifest(base)
    if set(rows)!=EXPECTED|META:
        raise ValueError("unexpected pinned upstream payload")
    if set(AGENTS)!={n for n in EXPECTED if n.startswith("rmm-agent-")}:
        raise ValueError("agent coverage mismatch")
    files={}
    for name,h in AGENTS.items():
        matches=list(downloaded.glob("*/"+name.replace("rmm-agent-","farman-agent-",1)))
        if len(matches)!=1 or sha(checked_file(matches[0].parent,matches[0].name))!=h:
            raise ValueError("candidate absent or hash mismatch: "+name)
        files[name]=matches[0]
    output.mkdir()
    for name in sorted((EXPECTED-set(AGENTS)) | (META-{"SBOM.spdx.json"}) | {"LICENSE","THIRD_PARTY_NOTICES"}):
        shutil.copyfile(checked_file(base,name),output/name)
    for name,source in files.items():
        shutil.copyfile(source,output/name)
    for name in ("install.sh","uninstall.sh"):
        (output/name).chmod(0o755)
    metadata={"status":"RELEASE_CANDIDATE","version":VERSION,"candidate_run":RUN,
       "source_commit":"71cc5301d36f2ecd7c9b23275c1027b07885bacf",
       "agent_versions":{n:VERSION for n in sorted(AGENTS)},
       "agent_sha256":AGENTS,"sidecar_source":BASE_IMAGE,
       "native_agent_acceptance":["windows-amd64","linux-amd64","darwin-arm64"],
       "cross_compile_only":["windows-arm64","linux-arm64","darwin-amd64"],
       "sidecar_compatibility":"not independently accepted for this mixed build",
       "deployment_authorized":False}
    (output/"FARMAN-RELEASE.json").write_text(json.dumps(metadata,indent=2)+"\n","utf-8")
    print("SIX_PLATFORM_UNSIGNED_DRAFT_PASS")
def finish(output):
    root=Path(output)
    sbom=json.loads(checked_file(root,"SBOM.spdx.json").read_text("utf-8"))
    if not sbom.get("packages") or not str(sbom.get("spdxVersion","")).startswith("SPDX-"):
        raise ValueError("dependency SBOM missing")
    required=EXPECTED|META|{"LICENSE","THIRD_PARTY_NOTICES","FARMAN-RELEASE.json"}
    if {p.name for p in root.iterdir()}!=required:
        raise ValueError("unexpected payload")
    (root/"SHA256SUMS").write_text("".join(sha(checked_file(root,n))+"  "+n+"\n" for n in sorted(required)),"ascii")
    assert read_manifest(root)=={n:sha(root/n) for n in required}
    print("DRAFT_MANIFEST_PASS",len(required),sha(root/"SHA256SUMS"))
if __name__=="__main__":
    if sys.argv[1]=="assemble":
        assemble(*sys.argv[2:])
    elif sys.argv[1]=="finish":
        finish(sys.argv[2])
    else:
        raise ValueError("unknown operation")
