package settings

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "time"

 "github.com/p1ngu/rmm/internal/config"
 "github.com/p1ngu/rmm/internal/models"
 "github.com/p1ngu/rmm/internal/store"
)

const FarmanOperationalKey = "farman.operational_limits"

func FarmanOperationalTargetKey(kind,id string)string{return FarmanOperationalKey+"."+kind+"."+id}

type FarmanOperationalLimits struct {
 AutonomousTimeoutCapSeconds int `json:"autonomous_timeout_cap_seconds"`
 ResultWaitSeconds int `json:"result_wait_seconds"`
 OutputPageBytes int `json:"output_page_bytes"`
 JobOutputCaptureBytes int `json:"job_output_capture_bytes"`
}

// Strict input shape makes omitted fields an error, not implicit unlimited.
type FarmanOperationalInput struct {
 AutonomousTimeoutCapSeconds *int `json:"autonomous_timeout_cap_seconds"`
 ResultWaitSeconds *int `json:"result_wait_seconds"`
 OutputPageBytes *int `json:"output_page_bytes"`
 JobOutputCaptureBytes *int `json:"job_output_capture_bytes"`
}
func(in FarmanOperationalInput) Limits()(FarmanOperationalLimits,error){
 if in.JobOutputCaptureBytes==nil{v:=1<<20;in.JobOutputCaptureBytes=&v}
 if in.AutonomousTimeoutCapSeconds==nil||in.ResultWaitSeconds==nil||in.OutputPageBytes==nil{return FarmanOperationalLimits{},fmt.Errorf("timeout, result wait and output page limits are required")}
 p:=FarmanOperationalLimits{*in.AutonomousTimeoutCapSeconds,*in.ResultWaitSeconds,*in.OutputPageBytes,*in.JobOutputCaptureBytes}
 return p,p.Validate()
}
func(p FarmanOperationalLimits) Validate()error{
 if p.AutonomousTimeoutCapSeconds<0||p.ResultWaitSeconds<0||p.ResultWaitSeconds>86400||p.OutputPageBytes<0||p.OutputPageBytes>2<<20||p.JobOutputCaptureBytes<0{return fmt.Errorf("operational limits out of range; zero means unlimited")}
 return nil
}
func(p FarmanOperationalLimits) Apply(cfg *config.Config)*config.Config{
 var copy config.Config
 if cfg!=nil{copy=*cfg}
 copy.FarmanAutonomousTimeoutSec=&p.AutonomousTimeoutCapSeconds
 copy.FarmanResultWaitSec=&p.ResultWaitSeconds
 copy.FarmanOutputPageBytes=&p.OutputPageBytes
 copy.FarmanJobOutputCaptureBytesValue=&p.JobOutputCaptureBytes
 return &copy
}
type FarmanOperationalReader interface {
 GetAppSetting(context.Context,string)(*store.AppSetting,error)
 GetFarmanOperationalDeviceSetting(context.Context,string)(*store.AppSetting,string,string,error)
}
// Defaults are deployment fallback only, not a mutable global policy.
func FarmanOperationalDefaults(cfg *config.Config)FarmanOperationalLimits{
 return FarmanOperationalLimits{cfg.AutonomousTimeoutCapSeconds(),int(cfg.FarmanResultWait()/time.Second),cfg.FarmanOutputPageSize(),cfg.FarmanJobOutputCaptureBytes()}
}
func FarmanOperationalTarget(ctx context.Context,st FarmanOperationalReader,kind,id string)(*FarmanOperationalLimits,error){
 row,e:=st.GetAppSetting(ctx,FarmanOperationalTargetKey(kind,id))
 if errors.Is(e,store.ErrNotFound){return nil,nil}
 if e!=nil{return nil,e}
 return parseFarmanOperational(row)
}
func parseFarmanOperational(row *store.AppSetting)(*FarmanOperationalLimits,error){
 if row==nil||row.IsSecret{return nil,fmt.Errorf("invalid stored operational policy")}
 var in FarmanOperationalInput
 if e:=json.Unmarshal([]byte(row.Value),&in);e!=nil{return nil,e}
 p,e:=in.Limits();if e!=nil{return nil,e};return &p,nil
}
type FarmanResolvedOperational struct{
 Limits FarmanOperationalLimits `json:"limits"`
 Source string `json:"source"`
 SourceID string `json:"source_id,omitempty"`
 UpdatedAt *time.Time `json:"updated_at,omitempty"`
}
func FarmanOperationalForDevice(ctx context.Context,st FarmanOperationalReader,cfg *config.Config,a *models.Agent)(FarmanResolvedOperational,error){
 if a==nil||a.ID==""{return FarmanResolvedOperational{},fmt.Errorf("device required")}
 // The caller's Agent may predate a membership change; resolve by its ID,
 // not its cached GroupID. The store reads membership and policies together.
 row,source,sourceID,e:=st.GetFarmanOperationalDeviceSetting(ctx,a.ID)
 if e!=nil{return FarmanResolvedOperational{},e}
 if row!=nil{
  p,e:=parseFarmanOperational(row);if e!=nil{return FarmanResolvedOperational{},e}
  var updated *time.Time
  if !row.UpdatedAt.IsZero(){updated=&row.UpdatedAt}
  return FarmanResolvedOperational{Limits:*p,Source:source,SourceID:sourceID,UpdatedAt:updated},nil
 }
 p:=FarmanOperationalDefaults(cfg)
 return FarmanResolvedOperational{Limits:p,Source:"default"},p.Validate()
}
