package fileworkspace

import "errors"

// ContractV1 is a local, read-only adapter contract. The host remains
// responsible for authentication, scope, authorization and audit.
const ContractV1 = "farman.workspace.metadata/v1"

type ListRequestV1 struct {
 Contract string `json:"contract"`
 Path string `json:"path"`
 Limit int `json:"limit"`
}

type ListResponseV1 struct {
 Contract string `json:"contract"`
 Entries []Entry `json:"entries"`
 More bool `json:"more"`
}

// MetadataProviderV1 exposes no mutation operations or root selection.
type MetadataProviderV1 interface {
 ListMetadataV1(ListRequestV1) (ListResponseV1, error)
}

// NewMetadataAdapterV1 wraps an existing host-owned workspace; ownership
// and lifecycle remain with the host. This is not an authorization boundary.
func NewMetadataAdapterV1(w *Workspace) (MetadataProviderV1, error) {
 if w == nil { return nil, errors.New("workspace unavailable") }
 return metadataAdapterV1{workspace:w}, nil
}

type metadataAdapterV1 struct { workspace *Workspace }

func (a metadataAdapterV1) ListMetadataV1(req ListRequestV1) (ListResponseV1,error) {
 if req.Contract != ContractV1 { return ListResponseV1{},errors.New("unsupported workspace contract") }
 entries,more,err := a.workspace.List(req.Path,req.Limit)
 if err != nil { return ListResponseV1{},err }
 return ListResponseV1{Contract:ContractV1,Entries:entries,More:more},nil
}
