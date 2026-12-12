// Package fileworkspace implements bounded metadata-only access to an
// explicitly configured local workspace. It has no network or MCP handler.
package fileworkspace

import (
 "errors"
 "io"
 "io/fs"
 "os"
 "strings"
)

const MaxEntries = 128

type Entry struct {
 Name string `json:"name"`
 Kind string `json:"kind"`
 Size int64 `json:"size,omitempty"`
}

type Workspace struct { root *os.Root }

func Open(configuredRoot string) (*Workspace, error) {
 if configuredRoot == "" { return nil, errors.New("workspace is disabled") }
 root, err := os.OpenRoot(configuredRoot)
 if err != nil { return nil, err }
 return &Workspace{root:root}, nil
}

func (w *Workspace) Close() error { return w.root.Close() }

// The protocol uses portable relative paths only. In particular, Windows
// alternate data streams, drive names, UNC and device paths are disallowed.
func validPath(path string) bool {
 return fs.ValidPath(path) && !strings.ContainsAny(path, ":\\\x00") && len(path) <= 1024
}

func (w *Workspace) List(path string, limit int) ([]Entry, bool, error) {
 if !validPath(path) || limit < 1 || limit > MaxEntries {
  return nil, false, errors.New("invalid workspace path or limit")
 }
 // os.Root prevents symbolic-link traversal outside the configured root.
 f, err := w.root.Open(path)
 if err != nil { return nil, false, errors.New("workspace path unavailable") }
 defer f.Close()
 st, err := f.Stat()
 if err != nil || !st.IsDir() { return nil, false, errors.New("not a directory") }
 dirs, err := f.ReadDir(limit+1)
 if err != nil && !errors.Is(err, io.EOF) { return nil, false, errors.New("directory read failed") }
 more := len(dirs)>limit
 if more { dirs=dirs[:limit] }
 result:=make([]Entry,0,len(dirs))
 for _,d:=range dirs {
  kind:="other"
  // Do not follow links or disclose link targets.
  if d.Type()&fs.ModeSymlink != 0 { kind="symlink" } else if d.IsDir() { kind="directory" } else if d.Type().IsRegular() { kind="file" }
  result=append(result,Entry{Name:d.Name(),Kind:kind})
 }
 return result,more,nil
}
