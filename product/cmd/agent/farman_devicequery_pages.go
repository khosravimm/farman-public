package main

import (
 "encoding/json"
 "fmt"
 "runtime"
 "time"

 "github.com/p1ngu/rmm/internal/protocol"
)

// A fresh observation per request, not a durable snapshot. A changing process
// list may shift between requests; the returned metadata makes this explicit.
// No byte slicing of JSON, and no allocation based on a caller's count.
type deviceQueryPager interface {
 count() int
 page(start,end int) map[string]any
}
type deviceQueryRows[T any] struct{
 key string
 rows []T
 meta map[string]any
}
func(p deviceQueryRows[T]) count()int{return len(p.rows)}
func(p deviceQueryRows[T]) page(start,end int)map[string]any{
 result:=make(map[string]any,len(p.meta)+7)
 for k,v:=range p.meta{result[k]=v}
 result[p.key]=p.rows[start:end]
 result["available"]=len(p.rows)
 result["offset"]=start
 result["returned"]=end-start
 result["has_more"]=end<len(p.rows)
 result["snapshot"]="fresh_observation"
 if end<len(p.rows){result["next_offset"]=end}
 return result
}
func marshalDeviceQueryResponse(req protocol.DeviceQueryRequest,result any,now time.Time)([]byte,error){
 envelope:=map[string]any{"query":req.Query,"params":req.Params,"os":runtime.GOOS,"collected":now.UTC().Format(time.RFC3339)}
 encode:=func(v any)([]byte,error){envelope["result"]=v;return json.Marshal(envelope)}
 p,ok:=result.(deviceQueryPager)
 if !ok{
  b,e:=encode(result)
  if e!=nil{return nil,e}
  if len(b)>protocol.MaxDeviceQueryOutput{return nil,fmt.Errorf("query result exceeds transport page capacity; narrow the query or use a paged catalog query")}
  return b,nil
 }
 start:=protocol.DeviceQueryInt(req,"offset")
 if start<0||start>p.count(){return nil,fmt.Errorf("offset is outside this fresh observation; restart at offset 0")}
 n:=p.count()-start
 if limit:=protocol.DeviceQueryInt(req,"limit");limit>0&&limit<n{n=limit}
 // Fit complete records into a bounded wire page; binary search avoids
 // encoding a huge requested result just to reject it.
 best,e:=encode(p.page(start,start))
 if e!=nil{return nil,e}
 if len(best)>protocol.MaxDeviceQueryOutput{return nil,fmt.Errorf("query metadata exceeds transport page capacity")}
 lo,hi,bestN:=1,n,0
 for lo<=hi{
  mid:=lo+(hi-lo)/2
  // Each record requires at least one byte, so never serialize an unbounded page.
  if mid>protocol.MaxDeviceQueryOutput {hi=protocol.MaxDeviceQueryOutput;continue}
  b,e:=encode(p.page(start,start+mid));if e!=nil{return nil,e}
  if len(b)<=protocol.MaxDeviceQueryOutput{best,bestN=b,mid;lo=mid+1}else{hi=mid-1}
 }
 if n>0&&bestN==0{return nil,fmt.Errorf("one query record exceeds transport page capacity")}
 return best,nil
}
