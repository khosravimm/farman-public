#!/usr/bin/env python3
"""Connect opt-in identity grants to existing preapproved MCP dispatch."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
here=Path(__file__).resolve().parent
dest=root/"internal/farmanprivilegedprofile"
dest.mkdir()
for p in (here.parent.parent/"privilegedprofile").glob("*.go"):
    (dest/p.name).write_bytes(p.read_bytes())
p=root/"internal/ai/farman_l4_identity.go"
if p.exists():raise ValueError("duplicate L4 gate")
p.write_bytes((here/"runtime.go.txt").read_bytes())
(root/"internal/ai/farman_l4_identity_test.go").write_bytes((here/"runtime_test.go.txt").read_bytes())
p=root/"internal/ai/autonomy.go"
s=p.read_text()
anchor="\t\tscriptID := sc.ID\n\t\tbasis := \"pre-approved by \""
replacement="\t\tif ok,reason:=tc.farmanL4IdentityGate(ctx,in.AgentID,sc);!ok{return errResult(\"L4 identity grant denied: \"+reason)}\n"+anchor
if s.count(anchor)!=1:raise ValueError("unexpected L4 dispatch anchor")
p.write_text(s.replace(anchor,replacement))
print("Farman opt-in L4 identity policy connected")
