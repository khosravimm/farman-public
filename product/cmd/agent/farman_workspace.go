package main

import (
 "errors"
 "os"
 "path/filepath"

 workspace "github.com/p1ngu/rmm/internal/farmanworkspace"
 "github.com/p1ngu/rmm/internal/protocol"
)

// Local operator configuration only. The request cannot supply a root.
// No file contents, write, traversal, executable, or remote session are exposed.
func queryFarmanWorkspace(req protocol.DeviceQueryRequest) (any, error) {
 root := os.Getenv("FARMAN_FILE_WORKSPACE_ROOT")
 if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) == filepath.VolumeName(root)+string(os.PathSeparator) {
  return nil, errors.New("dedicated file workspace not configured")
 }
 w,err:=workspace.Open(root)
 if err!=nil {return nil,errors.New("workspace unavailable")}
 defer w.Close()
 path:=req.Params["path"]
 if path=="" {path="."}
 provider,err:=workspace.NewMetadataAdapterV1(w)
 if err!=nil {return nil,err}
 result,err:=provider.ListMetadataV1(workspace.ListRequestV1{Contract:workspace.ContractV1,Path:path,Limit:protocol.DeviceQueryInt(req,"limit")})
 if err!=nil {return nil,err}
 return map[string]any{"entries":result.Entries,"more":result.More,"scope":"configured_workspace_root","path":path,"metadata_only":true},nil
}
