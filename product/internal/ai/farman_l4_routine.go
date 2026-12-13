package ai

import (
	"context"
	"strings"

	"github.com/google/uuid"
	"github.com/p1ngu/rmm/internal/autonomy"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/store"
)

// This branch is narrower than ordinary released-routine autonomy: it requires
// an independently issued exact grant and never falls back to another path.
func farmanRunReleasedRoutine(ctx context.Context,tc ToolContext,agentID,scriptID,grantID string,values map[string]any,timeout int) ToolResult {
	if tc.Channel!=ChannelMCP || tc.Store==nil || tc.Jobs==nil || tc.Permissions==nil ||
		!tc.Permissions[models.PermDevicesView] || !tc.Permissions[models.PermScriptsView] || !tc.Permissions[models.PermJobsCreate] {
		return errResult("L4 routine unavailable or unauthorized")
	}
	principal:=tc.principal()
	userID:=strings.TrimPrefix(principal,"mcp:")
	uid,err:=uuid.Parse(userID)
	if err!=nil||uid.String()!=userID{return errResult("authenticated user principal required")}
	gid,err:=uuid.Parse(grantID)
	if err!=nil||gid.String()!=grantID{return errResult("invalid L4 routine grant")}
	scoped,err:=tc.Store.UserHasScopes(ctx,userID)
	if err!=nil || (tc.ScopeUserID!="" && tc.ScopeUserID!=userID) ||
		(scoped && tc.ScopeUserID!=userID) || (!scoped && tc.ScopeUserID!="") || !tc.allows(ctx,agentID) {
		return errResult("L4 routine scope denied")
	}
	if allowed,why:=tc.autonomyDecision(ctx,ClassPreapproved);!allowed{return errResult(why)}
	if cap:=tc.Config.AutonomousTimeoutCapSeconds();cap>0&&timeout>cap{return errResult("L4 routine timeout exceeds configured autonomous limit")}
	agent,err:=tc.Store.GetAgent(ctx,agentID)
	if err!=nil||agent.Status!=models.AgentOnline||agent.RevokedAt!=nil{return errResult("device unavailable")}
	env,err:=tc.Store.GetL4Environment(ctx,agentID)
	if err!=nil||!env.L4Enabled||!env.Assigned||env.Stale{return errResult("L4 disabled or device environment restricted")}
	scope:=store.L4GrantScope{Principal:principal,DeviceID:agentID,Environment:env.Environment}
	g,err:=tc.Store.GetScopedL4Grant(ctx,grantID,scope)
	if err!=nil||g.RevokedAt!=nil||!g.Operations["released_routine"]||g.ScriptID!=scriptID{return errResult("L4 routine grant unavailable or mismatched")}
	sc,err:=tc.Store.GetScript(ctx,scriptID)
	if err!=nil||sc.Pending||!sc.AIReleaseCurrent()||sc.AIReleasedHash!=g.ScriptSHA256||len(sc.Variables)!=0{return errResult("exact routine release unavailable")}
	if err:=autonomy.CheckRelease(sc);err!=nil{return errResult("routine release denied")}
	params,err:=autonomy.ValidateParamValues(sc.Params,values)
	if err!=nil{return errResult(err.Error())}
	label:="L4 released routine: "+sc.Name
	id:=sc.ID
	j,err:=tc.Jobs.StartL4ReleasedRoutine(ctx,&models.Job{
		AgentID:agentID,Type:models.JobRunScript,Description:label,Shell:sc.Shell,Script:sc.Body,
		TimeoutSec:timeout,CreatedBy:principal,Autonomy:models.AutonomyPreapproved,ScriptID:&id,Params:params,
	},"L4 exact grant "+grantID,runLimits,store.L4RoutineDispatchBinding{GrantID:grantID,Scope:scope,ScriptID:id,ReleaseHash:sc.AIReleasedHash})
	if err!=nil{return errResult("L4 routine dispatch refused or unavailable")}
	return autonomousResult(ctx,tc,j,label)
}
