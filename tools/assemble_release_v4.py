#!/usr/bin/env python3
"""Build the unsigned .4 release from this run's six verified platform binaries."""
import json,os,re,shutil,sys
from pathlib import Path
from release_common import EXPECTED,META,checked_file,read_manifest,sha
BASE="ghcr.io/openrmm-project/openrmm-artifacts@sha256:91428e3716063afff19f845ba5dd487e5e8ba5d016927993b342034607b12c53"
VERSION="0.13.3-farman.4"
def assemble(b,d,r):
    b,d,r=map(Path,(b,d,r))
    assert not r.exists()
    assert set(read_manifest(b))==EXPECTED|META
    assert set(x.name for x in d.iterdir())=={"farman-agent4-ubuntu-latest-unsigned","farman-agent4-windows-latest-unsigned","farman-agent4-macos-15-unsigned"}
    agents={}
    for runner,platform in (("ubuntu-latest","linux"),("windows-latest","windows"),("macos-15","darwin")):
        p=d/("farman-agent4-"+runner+"-unsigned")
        rows=read_manifest(p)
        expected={"rmm-agent-"+platform+"-"+arch+(".exe" if platform=="windows" else "") for arch in ("amd64","arm64")}
        assert set(rows)==expected
        assert {x.name for x in p.iterdir()}==expected|{"SHA256SUMS","STATUS.txt"}
        for name,h in rows.items():
            assert name not in agents
            agents[name]=(checked_file(p,name),h)
    assert set(agents)=={n for n in EXPECTED if n.startswith("rmm-agent-")}
    commit=os.environ["GITHUB_SHA"];run=os.environ["GITHUB_RUN_ID"]
    assert re.fullmatch("[0-9a-f]{40}",commit) and run.isdigit()
    r.mkdir()
    for name in sorted((EXPECTED-set(agents))|(META-{"SBOM.spdx.json"})|{"LICENSE","THIRD_PARTY_NOTICES"}):
        shutil.copyfile(checked_file(b,name),r/name)
    for name,(p,h) in agents.items():
        shutil.copyfile(p,r/name)
        assert sha(r/name)==h
    for name in ("install.sh","uninstall.sh"):
        (r/name).chmod(0o755)
    data={"status":"RELEASE_CANDIDATE","version":VERSION,"source_commit":commit,"candidate_run":int(run),"agent_versions":{n:VERSION for n in sorted(agents)},"agent_sha256":{n:h for n,(_,h) in sorted(agents.items())},"sidecar_source":BASE,"native_agent_acceptance":["linux-amd64","windows-amd64","darwin-arm64"],"cross_compile_only":["linux-arm64","windows-arm64","darwin-amd64"],"sidecar_compatibility":"requires operational acceptance","deployment_authorized":False}
    (r/"FARMAN-RELEASE.json").write_text(json.dumps(data,indent=2)+"\n",encoding="utf-8")
    print("SIX_PLATFORM_UNSIGNED_DRAFT_PASS")
if __name__=="__main__":
    assemble(*sys.argv[1:])
