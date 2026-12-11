#!/usr/bin/env python3
"""Dedicated workspace-list tool over existing native query authorization."""
import argparse
import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
def once(s, old, new):
    if s.count(old) != 1:
        raise ValueError("unexpected anchor: " + old)
    return s.replace(old,new)
def main(root):
    p=root/"internal/ai/tools.go"
    raw=p.read_bytes()
    if hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()!="2ab09aaf2e9696968110ec78f8969b0e151d0a38":
        raise ValueError("unexpected pinned tools.go")
    s=raw.decode()
    s=once(s,'if permission == "" || perms[permission] {','if t.Function.Name == "list_workspace_files" && (!perms[models.PermDevicesView] || !perms[models.PermDevicesFiles]) {\n\t\t\tcontinue\n\t\t}\n\t\tif permission == "" || perms[permission] {')
    p.write_bytes(s.encode())
    p=root/"internal/ai/autonomy.go"
    s=p.read_text(encoding="utf-8")
    if '"workspace_files"' not in s or 'workspace query is not authorized for autonomous execution' not in s:
        raise ValueError("metadata workspace overlay required")
    s=once(s,'"query_device":           ClassDeviceQuery,','"query_device":           ClassDeviceQuery,\n\t"list_workspace_files": ClassDeviceQuery,')
    s=once(s,'var autonomyToolDefs = []Tool{','var autonomyToolDefs = []Tool{\n\tfarmanWorkspaceListTool,')
    s=once(s,'case "query_device":\n\t\treturn models.PermDevicesView, true','case "list_workspace_files":\n\t\treturn models.PermDevicesFiles, true\n\tcase "query_device":\n\t\treturn models.PermDevicesView, true')
    s=once(s,'case "query_device":\n\t\treturn queryDevice(ctx, tc, args), true','case "list_workspace_files":\n\t\treturn farmanListWorkspaceFiles(ctx, tc, args), true\n\tcase "query_device":\n\t\treturn queryDevice(ctx, tc, args), true')
    p.write_bytes(s.encode())
    # Extend the upstream exact-name allowlist for this single read-only alias.
    # All other autonomous classes and change-tool assertions remain unchanged.
    p=root/"internal/ai/autonomy_test.go"
    raw=p.read_bytes()
    if hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()!="70c67ace6c48296648b3c1a6780cc8bc96b6d8ce":
        raise ValueError("unexpected pinned autonomy_test.go")
    s=once(raw.decode(),'name != "query_device" && name != "run_preapproved_action"','name != "query_device" && name != "list_workspace_files" && name != "run_preapproved_action"')
    p.write_bytes(s.encode())
    for name in ("farman_list_workspace.go","farman_list_workspace_test.go"):
        (root/"internal/ai"/name).write_bytes((HERE/name).read_bytes())
    print("Farman dedicated metadata workspace tool applied")
if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("root",type=Path)
    main(parser.parse_args().root)
