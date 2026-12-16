package fileworkspace

import (
 "os"
 "path/filepath"
 "testing"
)

func TestMetadataContractV1(t *testing.T) {
 root:=t.TempDir()
 if err:=os.WriteFile(filepath.Join(root,"fixture.txt"),[]byte("fixture"),0600);err!=nil {t.Fatal(err)}
 w,err:=Open(root);if err!=nil {t.Fatal(err)};defer w.Close()
 p,err:=NewMetadataAdapterV1(w);if err!=nil {t.Fatal(err)}
 got,err:=p.ListMetadataV1(ListRequestV1{Contract:ContractV1,Path:".",Limit:1})
 if err!=nil||got.Contract!=ContractV1||len(got.Entries)!=1||got.Entries[0].Name!="fixture.txt"||got.More {t.Fatalf("unexpected result: %+v %v",got,err)}
 for _,req:=range []ListRequestV1{
 {Contract:"unknown",Path:".",Limit:1},
 {Contract:ContractV1,Path:"../",Limit:1},
 {Contract:ContractV1,Path:".",Limit:0},
 {Contract:ContractV1,Path:".",Limit:MaxEntries+1},
 } {if _,err:=p.ListMetadataV1(req);err==nil {t.Errorf("accepted invalid request: %+v",req)}}
 if _,err:=NewMetadataAdapterV1(nil);err==nil {t.Fatal("accepted nil workspace")}
}
