package fileworkspace

import (
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "io"
 "io/fs"
 "os"
 "strings"
 "unicode/utf8"
)

// Action is for an explicitly approved, dedicated non-sensitive workspace.
// This package is only the local filesystem implementation, not an authority
// decision. No autonomous query may invoke ApplyAction.
const MaxActionText = 4096
const MaxActionCopy = 1 << 20

type Action struct {
 Operation string `json:"operation"`
 Path string `json:"path"`
 Destination string `json:"destination,omitempty"`
 Text string `json:"text,omitempty"`
 ExpectedSHA256 string `json:"expected_sha256,omitempty"`
}
type ActionResult struct {
 Operation string `json:"operation"`
 Path string `json:"path"`
 Destination string `json:"destination,omitempty"`
 Bytes int `json:"bytes,omitempty"`
 SHA256 string `json:"sha256,omitempty"`
 Text *string `json:"text,omitempty"`
}

func actionPath(s string) bool {
 if s=="." || !validPath(s) || strings.TrimSpace(s)!=s || len(s)>512 {return false}
 // Use portable relative names, refuse reserved Windows names and suffixes.
 for _,part:=range strings.Split(s,"/"){
  if strings.TrimRight(part," .")!=part || strings.ContainsAny(part,"<>\"|?*") {return false}
  base:=strings.ToUpper(strings.SplitN(part,".",2)[0])
  switch base {case "CON","PRN","AUX","NUL","COM1","COM2","COM3","COM4","COM5","COM6","COM7","COM8","COM9","LPT1","LPT2","LPT3","LPT4","LPT5","LPT6","LPT7","LPT8","LPT9":return false}
  for _,r:=range part{if r<32||r==127{return false}}
 }
 return utf8.ValidString(s)
}
func validSHA(s string)bool{b,e:=hex.DecodeString(s);return e==nil&&len(b)==sha256.Size&&s==strings.ToLower(s)}
func ValidateAction(a Action)error{
 if !actionPath(a.Path){return errors.New("invalid relative action path")}
 if !utf8.ValidString(a.Text)||strings.ContainsRune(a.Text,0)||len(a.Text)>MaxActionText{return errors.New("invalid bounded UTF-8 text")}
 switch a.Operation {
 case "mkdir","read_text":
  if a.Text!=""||a.Destination!=""||a.ExpectedSHA256!=""{return errors.New("unexpected action fields")}
 case "create_text":
  if a.Destination!=""||a.ExpectedSHA256!=""{return errors.New("unexpected action fields")}
 case "copy_file":
  if !actionPath(a.Destination)||a.Path==a.Destination||a.Text!=""||!validSHA(a.ExpectedSHA256){return errors.New("copy requires distinct destination and expected source SHA-256")}
 case "remove_file":
  if a.Destination!=""||a.Text!=""||!validSHA(a.ExpectedSHA256){return errors.New("remove requires expected source SHA-256")}
 case "remove_empty_dir":
  if a.Destination!=""||a.Text!=""||a.ExpectedSHA256!=""{return errors.New("unexpected action fields")}
 default:return errors.New("unsupported workspace action")
 }
 return nil
}

// OpenFile on os.Root protects against escape; preflight and f.Stat refuse
// non-regular endpoints. Owner must provision a dedicated, non-sensitive
// directory without mounts, hardlinks, special files or untrusted local writers.
// The package is not a general filesystem sandbox.
func (w *Workspace) readRegular(path string, max int)([]byte,error){
 st,e:=w.root.Lstat(path)
 if e!=nil||!st.Mode().IsRegular()||st.Size()>int64(max){return nil,errors.New("regular file unavailable or too large")}
 f,e:=w.root.Open(path);if e!=nil{return nil,errors.New("file unavailable")};defer f.Close()
 after,e:=f.Stat();if e!=nil||!after.Mode().IsRegular()||!os.SameFile(st,after)||after.Size()>int64(max){return nil,errors.New("file changed")}
 data,e:=io.ReadAll(io.LimitReader(f,int64(max)+1));if e!=nil||len(data)>max{return nil,errors.New("bounded read failed")}
 return data,nil
}
func digestText(data []byte)string{h:=sha256.Sum256(data);return hex.EncodeToString(h[:])}
func (w *Workspace) createExclusive(path string,data []byte)error{
 f,e:=w.root.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if e!=nil{return errors.New("destination unavailable or already exists")}
 _,we:=f.Write(data)
 se:=f.Sync()
 ce:=f.Close()
 if we!=nil||se!=nil||ce!=nil{_ = w.root.Remove(path);return errors.New("file creation failed")}
 return nil
}

// ApplyAction is intentionally not wired to the agent's autonomous dispatcher.
// A future caller must perform native per-job approval, permission and scope
// checks before execution. All mutations are bounded and never overwrite a
// destination or recursively remove a tree.
func (w *Workspace) ApplyAction(a Action)(ActionResult,error){
 r:=ActionResult{Operation:a.Operation,Path:a.Path,Destination:a.Destination}
 if e:=ValidateAction(a);e!=nil{return r,e}
 switch a.Operation {
 case "mkdir":
  if e:=w.root.Mkdir(a.Path,0700);e!=nil{return r,errors.New("directory creation failed")}
 case "create_text":
  b:=[]byte(a.Text);if e:=w.createExclusive(a.Path,b);e!=nil{return r,e};r.Bytes=len(b);r.SHA256=digestText(b)
 case "read_text":
  b,e:=w.readRegular(a.Path,MaxActionText);if e!=nil{return r,e}
  if !utf8.Valid(b)||strings.ContainsRune(string(b),0){return r,errors.New("not bounded UTF-8 text")}
  s:=string(b);r.Text=&s;r.Bytes=len(b);r.SHA256=digestText(b)
 case "copy_file":
  b,e:=w.readRegular(a.Path,MaxActionCopy);if e!=nil{return r,e}
  if digestText(b)!=a.ExpectedSHA256{return r,errors.New("source hash mismatch")}
  if e:=w.createExclusive(a.Destination,b);e!=nil{return r,e};r.Bytes=len(b);r.SHA256=digestText(b)
 case "remove_file":
  b,e:=w.readRegular(a.Path,MaxActionCopy);if e!=nil{return r,e}
  if digestText(b)!=a.ExpectedSHA256{return r,errors.New("source hash mismatch")}
  st,e:=w.root.Lstat(a.Path);if e!=nil||!st.Mode().IsRegular(){return r,errors.New("source unavailable")}
  if e:=w.root.Remove(a.Path);e!=nil{return r,errors.New("file removal failed")}
 case "remove_empty_dir":
  st,e:=w.root.Lstat(a.Path);if e!=nil||!st.IsDir()||st.Mode()&fs.ModeSymlink!=0{return r,errors.New("directory unavailable")}
  if e:=w.root.Remove(a.Path);e!=nil{return r,errors.New("directory is not empty or unavailable")}
 }
 return r,nil
}
