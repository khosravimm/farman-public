#!/usr/bin/env python3
"""Pinned overlay for opt-in, metadata-only workspace query."""
import argparse
import hashlib
from pathlib import Path

PINS = {
    "internal/protocol/devicequery.go": "dc02c30a7abb9f570ccdf8278a4d409ae741b0d0",
    "internal/protocol/devicequery_test.go": "1a51c08180ed29e3d7b3d1d41ae8e128d2075826",
    "internal/ai/autonomy.go": "1df6d9d63ccbfed643630b1cd9a651a12530cc86",
    "cmd/agent/devicequery.go": "088cc5f778f30e14749cd42d8ef3d958602acc0a",
}
HERE = Path(__file__).resolve().parent

def once(s, old, new):
    if s.count(old) != 1:
        raise ValueError("unexpected anchor: " + old)
    return s.replace(old, new)

def read(root, rel, agent=False):
    s = (root / rel).read_bytes()
    check = s
    if agent:
        anchor = b'\n\t\t"execution_identity": farmanExecutionIdentity(),'
        if check.count(anchor) != 1:
            raise ValueError("identity overlay missing")
        check = check.replace(anchor, b"")
    if hashlib.sha1(f"blob {len(check)}\0".encode()+check).hexdigest() != PINS[rel]:
        raise ValueError("unexpected upstream " + rel)
    return s.decode("utf-8")

def write(root, rel, s):
    (root / rel).write_bytes(s.encode("utf-8"))

def apply(root, agent):
    rel = "internal/protocol/devicequery.go"
    s = read(root, rel)
    s = once(s, 'DeviceQuerySystem: {},', 'DeviceQuerySystem: {},\n\t"workspace_files": {"limit": {min: 1, max: 32, def: "20"}},')
    s = once(s, '"fmt"', '"fmt"\n\t"io/fs"')
    s = once(s, 'var nameFilter =', 'var workspacePath = regexp.MustCompile(`^[\\p{L}\\p{N}\\p{M} ._/@+()-]{1,512}$`)\n\nvar nameFilter =')
    s = once(s, '"workspace_files": {"limit": {min: 1, max: 32, def: "20"}},', '"workspace_files": {"limit": {min: 1, max: 32, def: "20"}, "path": {pattern: workspacePath, def: "."}},')
    s = once(s, 'v = strings.TrimSpace(v)', 'if req.Query == "workspace_files" && name == "path" && given && (v == "" || v != strings.TrimSpace(v) || !fs.ValidPath(v) || len(v) > 512) {\n\t\t\treturn req, fmt.Errorf("invalid workspace relative path")\n\t\t}\n\t\tv = strings.TrimSpace(v)')
    write(root, rel, s)
    rel = "internal/protocol/devicequery_test.go"
    s = read(root, rel)
    s = once(s, "len(DeviceQueryNames()) != 7", "len(DeviceQueryNames()) != 8")
    write(root, rel, s)
    if agent:
        rel = "cmd/agent/devicequery.go"
        s = read(root, rel, agent=True)
        s = once(s, "case protocol.DeviceQuerySystem:\n", 'case "workspace_files":\n\t\tresult, err = queryFarmanWorkspace(req)\n\tcase protocol.DeviceQuerySystem:\n')
        write(root, rel, s)
        dest = root / "internal/farmanworkspace"
        dest.mkdir()
        for name in ("workspace.go", "workspace_test.go"):
            (dest / name).write_bytes((HERE.parent.parent / "fileworkspace" / name).read_bytes())
        for source in HERE.glob("farman_workspace*.go"):
            (root / "cmd/agent" / source.name).write_bytes(source.read_bytes())
    else:
        rel = "internal/ai/autonomy.go"
        s = read(root, rel)
        s = once(s, '"network","system","software"]', '"network","system","software","workspace_files"]')
        s = once(s, 'software (installed software read live, optional name filter, limit 1-200).', 'software (installed software read live, optional name filter, limit 1-200); workspace_files (metadata only in an owner-configured dedicated workspace, optional portable relative directory path (default .), limit 1-32, requires devices.files and autonomous query permission).')
        s = once(s, 'if !tc.allows(ctx, in.AgentID) {\n\t\treturn errResult("device is outside your access scope")\n\t}\n\tagent, err := tc.Store.GetAgent(ctx, in.AgentID)', 'if req.Query == "workspace_files" && (tc.Permissions == nil || !tc.Permissions[models.PermDevicesFiles]) {\n\t\treturn errResult("missing permission: devices.files")\n\t}\n\tif !tc.allows(ctx, in.AgentID) {\n\t\treturn errResult("device is outside your access scope")\n\t}\n\tagent, err := tc.Store.GetAgent(ctx, in.AgentID)')
        s = once(s, 'if !tc.hasPermission(models.PermJobsCreate) {\n\t\treturn errResult("this query needs approval', 'if req.Query == "workspace_files" {\n\t\treturn errResult("workspace query is not authorized for autonomous execution: " + why)\n\t}\n\tif !tc.hasPermission(models.PermJobsCreate) {\n\t\treturn errResult("this query needs approval')
        write(root, rel, s)
        (root / "internal/ai/farman_workspace_test.go").write_bytes((HERE / "server_test.txt").read_bytes())
    print("Farman workspace overlay applied")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("root", type=Path)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--agent", action="store_true")
    g.add_argument("--server", action="store_true")
    args = p.parse_args()
    apply(args.root, args.agent)
