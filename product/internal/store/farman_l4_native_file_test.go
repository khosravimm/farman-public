package store

import (
    "testing"

    "github.com/p1ngu/rmm/internal/models"
    "github.com/p1ngu/rmm/internal/protocol"
)

func TestL4NativeFileBindingValidation(t *testing.T) {
    binding := L4DirectDispatchBinding{
        GrantID: "grant",
        ClientID: "client",
        Scope: L4GrantScope{Principal:"mcp:user", DeviceID:"device", Environment:"development"},
    }
    valid := &models.Job{
        AgentID:"device", CreatedBy:"mcp:user",
        Type:protocol.JobTypeWorkspaceAction, Autonomy:models.AutonomyDirect,
        Script:`{"operation":"mkdir","path":"file-test"}`,
    }
    if err:=ValidateL4DirectJob(valid,binding);err!=nil { t.Fatalf("valid native file job refused: %v",err) }
    badShell:=*valid
    badShell.Shell="bash"
    if ValidateL4DirectJob(&badShell,binding)==nil {t.Fatal("shell mixed with native provider was accepted")}
    wrongType:=*valid
    wrongType.Type="arbitrary"
    if ValidateL4DirectJob(&wrongType,binding)==nil {t.Fatal("unsupported job type accepted")}
    malformed:=*valid
    malformed.Script=`{"operation":"mkdir","path":"../../escape"}`
    if ValidateL4DirectJob(&malformed,binding)==nil {t.Fatal("path escaping native provider scope accepted")}
    wrongPrincipal:=*valid
    wrongPrincipal.CreatedBy="mcp:other"
    if ValidateL4DirectJob(&wrongPrincipal,binding)==nil {t.Fatal("wrong principal accepted")}
}
