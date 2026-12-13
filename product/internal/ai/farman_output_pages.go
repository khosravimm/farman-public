package ai

import (
 "crypto/sha256"
 "encoding/json"
 "fmt"
 "strings"
 "unicode/utf8"

 "github.com/p1ngu/rmm/internal/models"
)

// Sanitize the complete stored result before slicing any page. Snapshot IDs
// are derived only from model-visible sanitized text and coverage flags.
type modelOutputStream struct {
 Text string
 Omitted bool
 CaptureMarker bool
}

func sanitizedOutputStream(raw string)modelOutputStream{
 var omitted bool
 text:=redactModelText(raw,0,&omitted)
 // This is a legacy agent's textual marker, not trusted structured metadata.
 return modelOutputStream{Text:text,Omitted:omitted,CaptureMarker:strings.HasSuffix(raw,"…(truncated)")}
}

func pageModelOutput(raw string,offset,limit int)(string,map[string]any,bool,error){
 return pageSanitizedOutput(sanitizedOutputStream(raw),offset,limit)
}

func pageSanitizedOutput(stream modelOutputStream,offset,limit int)(string,map[string]any,bool,error){
 if limit<0||limit>maxRedactionInput||offset<0{return "",nil,false,fmt.Errorf("invalid output page arguments")}
 sanitized:=stream.Text
 if offset>len(sanitized)||(offset<len(sanitized)&&!utf8.RuneStart(sanitized[offset])){return "",nil,false,fmt.Errorf("invalid UTF-8 output offset")}
 end:=len(sanitized)
 if limit>0&&end-offset>limit{
  end=offset+limit
  for end>offset&&!utf8.RuneStart(sanitized[end]){end--}
  if end==offset{return "",nil,false,fmt.Errorf("page size too small for the next UTF-8 character; choose a size that accommodates the character")}
 }
 info:=map[string]any{"offset":offset,"returned_bytes":end-offset,"available_bytes":len(sanitized),"has_more":end<len(sanitized),"sanitizer_omitted_data":stream.Omitted,"capture_truncation_marker_present":stream.CaptureMarker}
 if end<len(sanitized){info["next_offset"]=end}
 return sanitized[offset:end],info,stream.Omitted||stream.CaptureMarker||end<len(sanitized),nil
}

func addPagedJobOutput(out map[string]any,j *models.Job,stdoutOffset,stderrOffset,pageBytes int)error{
 return addPagedJobOutputChecked(out,j,stdoutOffset,stderrOffset,pageBytes,"")
}

func addPagedJobOutputChecked(out map[string]any,j *models.Job,stdoutOffset,stderrOffset,pageBytes int,expectedSnapshot string)error{
 stdoutStream,stderrStream:=sanitizedOutputStream(j.Stdout),sanitizedOutputStream(j.Stderr)
 // The snapshot includes job ID and stream boundaries, not raw credentials.
 // It is a consistency token, not a credential, archive, or integrity proof.
 encoded,_:=json.Marshal(struct{JobID string; Stdout,Stderr modelOutputStream}{j.ID,stdoutStream,stderrStream})
 snapshot:=fmt.Sprintf("%x",sha256.Sum256(encoded))
 if expectedSnapshot!=""&&expectedSnapshot!=snapshot{
  return fmt.Errorf("sanitized output snapshot changed; request both offsets from zero without output_snapshot_id, then continue with the new snapshot; do not rerun the job")
 }
 stdout,sp,sc,err:=pageSanitizedOutput(stdoutStream,stdoutOffset,pageBytes);if err!=nil{return err}
 stderr,ep,ec,err:=pageSanitizedOutput(stderrStream,stderrOffset,pageBytes);if err!=nil{return err}
 if stdout!=""||stderr!=""||stdoutOffset>0||stderrOffset>0{
  out["device_output"]=map[string]any{"stdout":stdout,"stderr":stderr}
  out["note"]=untrustedNote
 }
 terminal:=j.Status==models.JobCompleted||j.Status==models.JobFailed||j.Status==models.JobRejected
 out["output_pages"]=map[string]any{"stdout":sp,"stderr":ep,"page_bytes":pageBytes,"offset_unit":"sanitized UTF-8 bytes","output_snapshot_id":snapshot}
 out["output_coverage"]=map[string]any{"representation":"sanitized stored output, not raw process logs","terminal_status_observed":terminal,"capture_completeness":"unknown; legacy truncation markers are indicative only","sanitizer_omitted_data":stdoutStream.Omitted||stderrStream.Omitted,"capture_truncation_marker_present":stdoutStream.CaptureMarker||stderrStream.CaptureMarker,"snapshot_checked":expectedSnapshot!=""}
 if sc||ec{out["truncated"]=true}
 return nil
}

// A finite device/group policy is a per-response maximum, not a total data
// quota. Any authorized caller may request smaller pages and follow offsets.
func resolveOutputPageSize(policy int,requested *int)(int,error){
 if policy<0||policy>maxRedactionInput{return 0,fmt.Errorf("invalid output page policy")}
 if requested==nil{return policy,nil}
 n:=*requested
 if n<0||n>maxRedactionInput{return 0,fmt.Errorf("invalid output page arguments")}
 if policy>0&&(n==0||n>policy){return policy,nil}
 return n,nil
}
