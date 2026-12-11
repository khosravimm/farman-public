#!/usr/bin/env python3
"""Isolated candidate overlay: typed operations are native reviewed jobs only."""
import argparse,hashlib
from pathlib import Path
HERE=Path(__file__).resolve().parent
def once(s,a,b):
    if s.count(a)!=1:raise ValueError("unexpected anchor: "+a)
    return s.replace(a,b)
def edit(root,rel,changes,pin=None):
    p=root/rel;raw=p.read_bytes()
    if pin and hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()!=pin:raise ValueError("unexpected pinned "+rel)
    s=raw.decode()
    for a,b in changes:s=once(s,a,b)
    p.write_bytes(s.encode())
def copy(root,source,dest):
    p=root/dest
    if p.exists():raise ValueError("duplicate "+dest)
    p.write_bytes((HERE/source).read_bytes())
def apply(root,agent):
    dest=root/"internal/farmanworkspace"
    dest.mkdir(exist_ok=True)
    for name in ("workspace.go","workspace_test.go","actions.go","actions_test.go"):
        p=dest/name
        data=(HERE.parent.parent/"fileworkspace"/name).read_bytes()
        if p.exists():
            if p.read_bytes()!=data:raise ValueError("workspace source differs")
        else:p.write_bytes(data)
    copy(root,"farman_workspace_action.go","internal/protocol/farman_workspace_action.go")
    if agent:
        edit(root,"cmd/agent/main.go",[
            ('case job.Type == protocol.JobTypeDeviceQuery:', 'case job.Type == protocol.JobTypeWorkspaceAction:\n\t\tlog.Printf("running job %s (approved workspace action)",job.JobID)\n\t\texitCode,stdout,stderr=runFarmanWorkspaceAction(ctx,job.Script)\n\tcase job.Type == protocol.JobTypeDeviceQuery:')],"fb1e8e5a30be5b7c05615cc44e0769e21d843fbc")
        copy(root,"agent.go.txt","cmd/agent/farman_approved_workspace_action.go")
        copy(root,"agent_test.go.txt","cmd/agent/farman_approved_workspace_action_test.go")
    else:
        edit(root,"internal/jobs/jobs.go",[
            ('func (s *Service) dispatch(ctx context.Context, j *models.Job) {','func (s *Service) dispatch(ctx context.Context, j *models.Job) {\n\tif !s.workspaceActionDispatchAllowed(ctx,j) {return}')],"e2ad5d61b5fe812139ad2441c82345cddf7e92f2")
        # Typed file operations require actual agent result evidence, never a manual success override.
        edit(root,"internal/jobs/jobs.go",[
            ('func (s *Service) CompleteManual(ctx context.Context, jobID, actor string, success bool) (*models.Job, error) {\n\tj, err := s.store.GetJob(ctx, jobID)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n', 'func (s *Service) CompleteManual(ctx context.Context, jobID, actor string, success bool) (*models.Job, error) {\n\tj, err := s.store.GetJob(ctx, jobID)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tif j.Type==protocol.JobTypeWorkspaceAction{return nil,fmt.Errorf("workspace actions require an actual agent result; manual completion is not allowed")}\n')])
        copy(root,"jobs.go.txt","internal/jobs/farman_workspace_action.go")
        copy(root,"jobs_test.go.txt","internal/jobs/farman_workspace_action_test.go")
        edit(root,"internal/ai/autonomy.go",[
            ('"list_workspace_files": ClassDeviceQuery,','"list_workspace_files": ClassDeviceQuery,\n\t"propose_workspace_action": ClassChange,'),
            ('farmanWorkspaceListTool,','farmanWorkspaceListTool,\n\tfarmanWorkspaceActionTool,'),
            ('case "list_workspace_files":\n\t\treturn models.PermDevicesFiles, true','case "propose_workspace_action":\n\t\treturn models.PermJobsCreate,true\n\tcase "list_workspace_files":\n\t\treturn models.PermDevicesFiles, true'),
            ('case "list_workspace_files":\n\t\treturn farmanListWorkspaceFiles(ctx, tc, args), true','case "propose_workspace_action":\n\t\treturn proposeFarmanWorkspaceAction(ctx,tc,args),true\n\tcase "list_workspace_files":\n\t\treturn farmanListWorkspaceFiles(ctx, tc, args), true')])
        copy(root,"ai.go.txt","internal/ai/farman_workspace_action.go")
        copy(root,"ai_test.go.txt","internal/ai/farman_workspace_action_test.go")
        edit(root,"internal/ai/tools.go",[
            ('if permission == "" || perms[permission] {','if t.Function.Name=="propose_workspace_action"&&(!perms[models.PermDevicesView]||!perms[models.PermDevicesFiles]||!perms[models.PermJobsCreate]){continue}\n\t\tif permission == "" || perms[permission] {'),
            ('return jobForModel(job), nil','if job.Type==protocol.JobTypeWorkspaceAction&&(tc.Permissions==nil||!tc.Permissions[models.PermDevicesView]||!tc.Permissions[models.PermDevicesFiles]){return nil,fmt.Errorf("missing workspace file permission")}\n\treturn jobForModel(job), nil')])
        # All result-bearing MCP paths must enforce the same file permission.
        edit(root,"internal/ai/tools.go",[
            ('if tc.ScopeUserID != "" {\n\t\tjob, err := tc.Store.GetJob(ctx, in.JobID)\n\t\tif err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t\tif !tc.allows(ctx, job.AgentID) {\n\t\t\treturn nil, fmt.Errorf("job is outside your access scope")\n\t\t}\n\t}\n\treturn tc.Jobs.Cancel(ctx, in.JobID, "ai:"+tc.Actor)', 'job, err := tc.Store.GetJob(ctx, in.JobID)\n\tif err != nil {return nil,err}\n\tif !tc.allows(ctx,job.AgentID){return nil,fmt.Errorf("job is outside your access scope")}\n\tif job.Type==protocol.JobTypeWorkspaceAction&&(tc.Permissions==nil||!tc.Permissions[models.PermDevicesView]||!tc.Permissions[models.PermDevicesFiles]){return nil,fmt.Errorf("missing workspace file permission")}\n\treturn tc.Jobs.Cancel(ctx, in.JobID, "ai:"+tc.Actor)'),
            ('js = append(js, jobSummary{j.ID, j.AgentID, j.Description, j.Status})','if j.Type==protocol.JobTypeWorkspaceAction&&(tc.Permissions==nil||!tc.Permissions[models.PermDevicesView]||!tc.Permissions[models.PermDevicesFiles]){continue}\n\t\t\tjs = append(js, jobSummary{j.ID, j.AgentID, j.Description, j.Status})')])
        copy(root,"api_integration_test.go.txt","internal/api/farman_workspace_action_integration_test.go")
        # tools.go may not yet import protocol; use the native type string
        # only if the pinned file lacks the existing protocol import.
        p=root/"internal/ai/tools.go";s=p.read_text(encoding="utf-8")
        if '"github.com/p1ngu/rmm/internal/protocol"' not in s:
            s=once(s,'"github.com/p1ngu/rmm/internal/models"','"github.com/p1ngu/rmm/internal/models"\n\t"github.com/p1ngu/rmm/internal/protocol"');p.write_bytes(s.encode())
        edit(root,"internal/api/api.go",[
            ('func (s *Server) requireJobAgent(w http.ResponseWriter, r *http.Request, jobID string) bool {\n\tif s.scopeUserID(r) == "" {\n\t\treturn true\n\t}\n\tjob, err := s.store.GetJob(r.Context(), jobID)','func (s *Server) requireJobAgent(w http.ResponseWriter, r *http.Request, jobID string) bool {\n\tjob, err := s.store.GetJob(r.Context(), jobID)'),
            ('return s.requireAgent(w, r, job.AgentID)\n}\n\nfunc (s *Server) getJob','if job.Type=="farman_workspace_action"&&(!hasPermission(r,models.PermDevicesView)||!hasPermission(r,models.PermDevicesFiles)){writeErr(w,http.StatusForbidden,"missing workspace file permission");return false}\n\tif s.scopeUserID(r)==""{return true}\n\treturn s.requireAgent(w, r, job.AgentID)\n}\n\nfunc (s *Server) getJob'),
            ('writeJSON(w, http.StatusOK, map[string]any{"jobs": js})','if !hasPermission(r,models.PermDevicesView)||!hasPermission(r,models.PermDevicesFiles){f:=js[:0];for _,j:=range js{if j.Type!="farman_workspace_action"{f=append(f,j)}};js=f}\n\twriteJSON(w,http.StatusOK,map[string]any{"jobs":js})')])
    print("Farman approved workspace action candidate applied")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("root",type=Path);g=p.add_mutually_exclusive_group(required=True);g.add_argument("--agent",action="store_true");g.add_argument("--server",action="store_true");a=p.parse_args();apply(a.root,a.agent)
