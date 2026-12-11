// Package privilegedprofile evaluates explicitly granted L4 capabilities.
// This is a pure policy component. It does not execute, elevate, issue grants,
// modify native authorizations, or replace an existing approval decision.
package privilegedprofile

import "time"

type Operation string
const (
 ObserveIdentity Operation = "observe_identity"
 ReleasedRoutine Operation = "released_routine"
)

type Grant struct {
 ID, Principal, DeviceID string
 Environment string
 ExpiresAt time.Time
 Revoked bool
 Operations map[Operation]bool
}

type Request struct {
 Principal, DeviceID, Environment string
 Operation Operation
 // Supplied by trusted native authorization, not the client request.
 NativeAuthorized bool
 NativeReleaseVerified bool
 // Verified effective endpoint process identity, not a requested identity.
 EffectiveIdentity string
}

type Decision struct {
 Allowed bool
 Reason string
 GrantID string
}

// Evaluate must be called against current grant and native authorization.
// No decision grants a new permission or bypasses a native approval gate.
func Evaluate(g Grant, r Request, now time.Time) Decision {
 deny := func(reason string) Decision { return Decision{Reason:reason, GrantID:g.ID} }
 if g.ID=="" || g.Principal=="" || g.DeviceID=="" || r.Principal=="" || r.DeviceID=="" {
  return deny("missing_binding")
 }
 if g.Revoked || g.ExpiresAt.IsZero() || !now.Before(g.ExpiresAt) {
  return deny("inactive_grant")
 }
 if (g.Environment!="lab" && g.Environment!="development") || r.Environment!=g.Environment {
  return deny("environment_denied")
 }
 if g.Principal!=r.Principal || g.DeviceID!=r.DeviceID {
  return deny("scope_denied")
 }
 if !g.Operations[r.Operation] {
  return deny("operation_denied")
 }
 if !r.NativeAuthorized {
  return deny("native_authorization_required")
 }
 switch r.Operation {
 case ObserveIdentity:
  // Identity observation does not assume root/SYSTEM.
 case ReleasedRoutine:
  if !r.NativeReleaseVerified { return deny("native_release_required") }
  if r.EffectiveIdentity!="root" && r.EffectiveIdentity!="system" {
   return deny("privileged_identity_not_verified")
  }
 default:
  return deny("unsupported_operation")
 }
 return Decision{Allowed:true,Reason:"explicit_grant_and_native_authorization",GrantID:g.ID}
}
