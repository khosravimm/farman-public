package jobs

import (
 "context"
 "encoding/json"
 "fmt"
 "strings"
 workspace "github.com/p1ngu/rmm/internal/farmanworkspace"
 "github.com/p1ngu/rmm/internal/models"
 "github.com/p1ngu/rmm/internal/protocol"
)

// Only explicitly reviewed releases implement this job type.
// Do not infer this capability from a numeric version or accept lab suffixes.
const farmanWorkspaceActionVersion = "0.13.3-farman.4"

func supportsFarmanWorkspaceAction(version string) bool {
 return version == farmanWorkspaceActionVersion || version == "0.13.3-farman.5" || version == models.FarmanPagedQueryAgentVersion || version == models.FarmanOperationalRuntimeAgentVersion
}

func (s *Service) ProposeWorkspaceAction(ctx context.Context, agentID string, action workspace.Action, createdBy string) (*models.Job,error) {
 if err:=workspace.ValidateAction(action);err!=nil{return nil,err}
 a,err:=s.usableAgent(ctx,agentID);if err!=nil{return nil,err}
 if !supportsFarmanWorkspaceAction(a.Version) {return nil,fmt.Errorf("approved workspace actions require the exact supported Farman agent build")}
 raw,err:=json.Marshal(action);if err!=nil{return nil,err}
 j,err:=s.store.CreateJob(ctx,&models.Job{
  AgentID:agentID,Type:protocol.JobTypeWorkspaceAction,
  Description:"Approved workspace action: "+action.Operation,
  Script:string(raw),TimeoutSec:60,Status:models.JobAwaitingApproval,
  RequiresApproval:true,CreatedBy:createdBy,
 })
 if err!=nil{return nil,err}
 s.audit(ctx,createdBy,"job.propose",j.ID,map[string]any{"agent":agentID,"host":a.Hostname,"workspace_action":action.Operation,"path":action.Path,"destination":action.Destination,"requires_approval":true})
 return s.store.GetJob(ctx,j.ID)
}

func (s *Service) workspaceActionDispatchAllowed(ctx context.Context,j *models.Job) bool {
 if j.Type!=protocol.JobTypeWorkspaceAction{return true}
 if !j.RequiresApproval||j.ApprovedBy==nil||strings.TrimSpace(*j.ApprovedBy)==""||j.Autonomy!=models.AutonomyNone||j.BatchID!=nil||j.Shell!="" {return false}
 if j.Status!=models.JobPending&&j.Status!=models.JobSent{return false}
 a,err:=s.usableAgent(ctx,j.AgentID);if err!=nil||!supportsFarmanWorkspaceAction(a.Version){return false}
 var action workspace.Action
 return json.Unmarshal([]byte(j.Script),&action)==nil&&workspace.ValidateAction(action)==nil
}
