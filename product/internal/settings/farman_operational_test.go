package settings

import (
 "context"
 "testing"
 "github.com/p1ngu/rmm/internal/config"
 "github.com/p1ngu/rmm/internal/models"
 "github.com/p1ngu/rmm/internal/store"
)
type farmanOperationalFixture struct {
 settings map[string]string
 group string
}
func(f *farmanOperationalFixture)GetAppSetting(_ context.Context,key string)(*store.AppSetting,error){
 if raw,ok:=f.settings[key];ok{return &store.AppSetting{Key:key,Value:raw},nil}
 return nil,store.ErrNotFound
}
func(f *farmanOperationalFixture)GetFarmanOperationalDeviceSetting(ctx context.Context,id string)(*store.AppSetting,string,string,error){
 for _,target:=range []struct{kind,id string}{{"device",id},{"group",f.group}}{
  if target.id==""{continue}
  row,e:=f.GetAppSetting(ctx,FarmanOperationalTargetKey(target.kind,target.id))
  if e==store.ErrNotFound{continue}
  return row,target.kind,target.id,e
 }
 return nil,"default","",nil
}
func TestFarmanOperationalEffective(t *testing.T){
 ctx:=context.Background();cfg:=&config.Config{}
 group:="g";a:=&models.Agent{ID:"a",GroupID:&group}
 st:=&farmanOperationalFixture{settings:map[string]string{},group:group}
 resolve:=func(source string,cap int){
  t.Helper()
  p,e:=FarmanOperationalForDevice(ctx,st,cfg,a)
  if e!=nil||p.Source!=source||p.Limits.AutonomousTimeoutCapSeconds!=cap{t.Fatal(p,e)}
 }
 resolve("default",600)
 st.settings[FarmanOperationalTargetKey("group","g")]=`{"autonomous_timeout_cap_seconds":0,"result_wait_seconds":75,"output_page_bytes":0}`
 resolve("group",0)
 st.settings[FarmanOperationalTargetKey("device","a")]=`{"autonomous_timeout_cap_seconds":120,"result_wait_seconds":15,"output_page_bytes":4096}`
 resolve("device",120)
 delete(st.settings,FarmanOperationalTargetKey("device","a"));resolve("group",0)
 // The cached Agent still points at the old group after a move.
 st.group="";resolve("default",600)
 st.group="g";a.GroupID=nil;resolve("group",0)
 a.GroupID=&group
 p,e:=FarmanOperationalForDevice(ctx,st,cfg,a);if e!=nil{t.Fatal(e)}
 applied:=p.Limits.Apply(cfg)
 if applied.AutonomousTimeoutCapSeconds()!=0||applied.FarmanOutputPageSize()!=0||cfg.AutonomousTimeoutCapSeconds()!=600{t.Fatal("overlay mutated baseline or lost unlimited")}
 for _,raw:=range []string{`{}`,`{"autonomous_timeout_cap_seconds":-1,"result_wait_seconds":0,"output_page_bytes":0}`,`{"autonomous_timeout_cap_seconds":0,"result_wait_seconds":null,"output_page_bytes":0}`}{
  st.settings[FarmanOperationalTargetKey("device","a")]=raw
  if _,e:=FarmanOperationalForDevice(ctx,st,cfg,a);e==nil{t.Fatal(raw)}
 }
}
