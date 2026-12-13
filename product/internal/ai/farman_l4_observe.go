package ai

import (
    "context"
    "encoding/json"
    "strings"

    "github.com/google/uuid"
    "github.com/p1ngu/rmm/internal/models"
    "github.com/p1ngu/rmm/internal/protocol"
    "github.com/p1ngu/rmm/internal/store"
)

// An explicitly selected grant adds a restriction to the existing native
// read-only query. Never fall back to a proposal or a non-L4 dispatch.
func farmanObserveIdentity(ctx context.Context,tc ToolContext,agentID,grantID string,req protocol.DeviceQueryRequest,timeoutSec ...int) ToolResult {
    if tc.Channel!=ChannelMCP || req.Query!=protocol.DeviceQuerySystem || len(req.Params)!=0 {
        return errResult("L4 grant requires an MCP system query without parameters")
    }
    principal:=tc.principal()
    userID:=strings.TrimPrefix(principal,"mcp:")
    parsed,err:=uuid.Parse(userID)
    if err!=nil||parsed.String()!=userID {
        return errResult("L4 identity observation requires an authenticated user principal")
    }
    gid,err:=uuid.Parse(grantID)
    if err!=nil||gid.String()!=grantID {
        return errResult("invalid identity grant identifier")
    }
    if tc.Store==nil||tc.Jobs==nil||tc.Permissions==nil||!tc.Permissions[models.PermDevicesView] {
        return errResult("identity observation unavailable or unauthorized")
    }
    // The native MCP authorization reload supplies the actor and scope.
    // Independently verify consistency; an absent or foreign scope identifier
    // must not be interpreted as an unscoped user.
    scoped,err:=tc.Store.UserHasScopes(ctx,userID)
    if err!=nil || (tc.ScopeUserID!="" && tc.ScopeUserID!=userID) ||
        (scoped && tc.ScopeUserID!=userID) || (!scoped && tc.ScopeUserID!="") {
        return errResult("identity observation scope is inconsistent")
    }
    if !tc.allows(ctx,agentID) {
        return errResult("device is outside your access scope")
    }
    if allowed,why:=tc.autonomyDecision(ctx,ClassDeviceQuery);!allowed {
        return errResult(why)
    }
    agent,err:=tc.Store.GetAgent(ctx,agentID)
    if err!=nil||agent.Status!=models.AgentOnline||agent.RevokedAt!=nil {
        return errResult("device unavailable")
    }
    timeout:=90
    if len(timeoutSec)>0{timeout=timeoutSec[0]}
    if timeout>90&&!models.SupportsFarmanPagedQueries(agent.Version){return errResult("query timeout above 90 seconds requires Farman agent .6")}
    env,err:=tc.Store.GetL4Environment(ctx,agentID)
    if err!=nil||!env.Assigned||env.Stale||!env.L4Enabled||(env.Environment!="lab"&&env.Environment!="development") {
        return errResult("device environment restricted or stale")
    }
    scope:=store.L4GrantScope{Principal:principal,DeviceID:agentID,Environment:env.Environment}
    grant,err:=tc.Store.GetScopedL4Grant(ctx,grantID,scope)
    if err!=nil||grant.RevokedAt!=nil||!grant.Operations["observe_identity"] {
        return errResult("identity grant unavailable")
    }
    // The storage dispatch transaction rechecks environment, expiry and
    // revocation at the final send; this preliminary lookup is not authority.
    raw,_:=json.Marshal(protocol.DeviceQueryRequest{Query:protocol.DeviceQuerySystem})
    label:="Device query: system (L4 identity observation)"
    j,err:=tc.Jobs.StartL4IdentityObservation(ctx,&models.Job{
        AgentID:agentID,Type:models.JobDeviceQuery,Description:label,Script:string(raw),
        CreatedBy:principal,Autonomy:models.AutonomyQuery,TimeoutSec:timeout,
    },"autonomy: "+models.PermMCPAutonomyQuery,queryLimits,store.L4IdentityDispatchBinding{GrantID:grantID,Scope:scope})
    if err!=nil{return errResult("identity observation refused or unavailable")}
    return autonomousResult(ctx,tc,j,label)
}
