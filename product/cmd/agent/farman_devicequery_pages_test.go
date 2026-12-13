package main

import(
 "encoding/json"
 "context"
 "fmt"
 "strings"
 "testing"
 "time"
 "github.com/p1ngu/rmm/internal/protocol"
)
func TestFarmanDeviceQueryPages(t *testing.T){
 rows:=make([]map[string]string,3000)
 for i:=range rows{rows[i]=map[string]string{"name":strings.Repeat("فارسی",20)}}
 p:=deviceQueryRows[map[string]string]{key:"software",rows:rows}
 at,total,pages:=0,0,0
 for{
  req:=protocol.DeviceQueryRequest{Query:"software",Params:map[string]string{"limit":"0","offset":fmt.Sprint(at)}}
  b,e:=marshalDeviceQueryResponse(req,p,time.Now())
  if e!=nil||!json.Valid(b)||len(b)>protocol.MaxDeviceQueryOutput{t.Fatal(len(b),e)}
  var o struct{Result struct{Software []map[string]string;Available,Returned int;HasMore bool `json:"has_more"`;NextOffset int `json:"next_offset"`} }
  if e=json.Unmarshal(b,&o);e!=nil{t.Fatal(e)}
  r:=o.Result
  if r.Available!=len(rows)||len(r.Software)!=r.Returned||r.Returned==0{t.Fatal(r.Available,r.Returned)}
  total+=r.Returned;pages++
  if !r.HasMore{break}
  if r.NextOffset<=at{t.Fatal("no progress")};at=r.NextOffset
 }
 if total!=len(rows)||pages<2{t.Fatal(total,pages)}
 if b,e:=marshalDeviceQueryResponse(protocol.DeviceQueryRequest{Query:"disk"},strings.Repeat("x",protocol.MaxDeviceQueryOutput+1),time.Now());e==nil||b!=nil{t.Fatal("oversized JSON was not refused")}
}

func TestFarmanEventPagesAndQueryDeadline(t *testing.T){
 parent,cancel:=context.WithTimeout(context.Background(),2*time.Hour);defer cancel()
 child,stop:=deviceQueryContext(parent);defer stop()
 pd,_:=parent.Deadline();cd,ok:=child.Deadline()
 if !ok||!cd.Equal(pd){t.Fatal("hidden query deadline",cd,pd)}
 cancel();if child.Err()!=context.Canceled{t.Fatal("parent cancellation not propagated")}
 fallback,stopFallback:=deviceQueryContext(context.Background());defer stopFallback()
 d,ok:=fallback.Deadline();if !ok||time.Until(d)>90*time.Second||time.Until(d)<89*time.Second{t.Fatal("standalone fallback",d)}
 rows:=make([]eventRow,500)
 for i:=range rows{rows[i]=eventRow{Message:strings.Repeat("x",300)}}
 p:=eventQueryRows(rows,500,24,"linux")
 req:=protocol.DeviceQueryRequest{Query:"events",Params:map[string]string{"limit":"0"}}
 b,e:=marshalDeviceQueryResponse(req,p,time.Now())
 if e!=nil||!json.Valid(b)||len(b)>protocol.MaxDeviceQueryOutput{t.Fatal(e,len(b))}
 var v struct{Result struct{Available int;HasMore bool `json:"has_more"`;SourceCapped bool `json:"source_limit_may_have_been_reached"`;SourceLimit int `json:"source_scan_limit"`}}
 if e=json.Unmarshal(b,&v);e!=nil||v.Result.Available!=500||!v.Result.HasMore||!v.Result.SourceCapped||v.Result.SourceLimit!=500{t.Fatal(v,e)}
}
