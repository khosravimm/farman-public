package protocol

import (
	"strings"
	"testing"
)

func TestNormalizeDeviceQueryFillsDefaultsAndRefusesTheRest(t *testing.T) {
	got, err := NormalizeDeviceQuery(DeviceQueryRequest{Query: DeviceQueryProcesses, Params: map[string]string{"limit": " 007 "}})
	if err != nil || got.Params["limit"] != "7" || got.Params["sort"] != "cpu" {
		t.Fatalf("got %+v %v", got, err)
	}
	if got, err := NormalizeDeviceQuery(DeviceQueryRequest{Query: DeviceQueryDisk}); err != nil || got.Params != nil {
		t.Fatalf("disk: %+v %v", got, err)
	}
	for name, req := range map[string]DeviceQueryRequest{
		"unknown query":     {Query: "files"},
		"unknown parameter": {Query: DeviceQueryDisk, Params: map[string]string{"path": "/"}},
		"out of range":      {Query: DeviceQueryEvents, Params: map[string]string{"hours": "73"}},
		"not a number":      {Query: DeviceQueryProcesses, Params: map[string]string{"limit": "5; rm"}},
		"not in the list":   {Query: DeviceQueryNetwork, Params: map[string]string{"section": "routes"}},
		"shell in a filter": {Query: DeviceQueryServices, Params: map[string]string{"name": "x$(id)"}},
		"long filter":       {Query: DeviceQuerySoftware, Params: map[string]string{"name": strings.Repeat("a", 65)}},
	} {
		if _, err := NormalizeDeviceQuery(req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEveryCatalogQueryNormalizesWithDefaults(t *testing.T) {
	for _, name := range DeviceQueryNames() {
		if _, err := NormalizeDeviceQuery(DeviceQueryRequest{Query: name}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(DeviceQueryNames()) != 8 {
		t.Fatalf("catalog = %v", DeviceQueryNames())
	}
}

func TestFarmanQueryPagingNormalization(t *testing.T){
 for _,q:=range []string{DeviceQueryProcesses,DeviceQuerySoftware,DeviceQueryEvents}{
  for _,v:=range []string{"0","unlimited","Unlimited","500"}{
   req,e:=NormalizeDeviceQuery(DeviceQueryRequest{Query:q,Params:map[string]string{"limit":v,"offset":"25"}})
   if e!=nil||!DeviceQueryUsesPaging(req)||req.Params["offset"]!="25"{t.Fatal(req,e)}
   if strings.EqualFold(v,"unlimited")&&req.Params["limit"]!="0"{t.Fatal(req)}
  }
  for _,v:=range []string{"-1","2147483648","5;id"}{
   if _,e:=NormalizeDeviceQuery(DeviceQueryRequest{Query:q,Params:map[string]string{"limit":v}});e==nil{t.Fatal(v)}
  }
  req,e:=NormalizeDeviceQuery(DeviceQueryRequest{Query:q})
  if e!=nil||DeviceQueryUsesPaging(req){t.Fatal(req,e)}
 }
 for _,q:=range []string{"workspace_files"}{
  if _,e:=NormalizeDeviceQuery(DeviceQueryRequest{Query:q,Params:map[string]string{"limit":"unlimited"}});e==nil{t.Fatal(q)}
 }
}
