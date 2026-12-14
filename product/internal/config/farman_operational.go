package config

import (
 "fmt"
 "strconv"
 "strings"
 "time"
)

// Unset preserves defaults; zero or unlimited removes the additional
// operational cap, not authorization or transport constraints.
func parseFarmanOperationalOption(raw string,max int)(*int,error){
 raw=strings.TrimSpace(raw)
 if raw==""{return nil,nil}
 if strings.EqualFold(raw,"unlimited"){raw="0"}
 n,err:=strconv.Atoi(raw)
 if err!=nil||n<0||(max>0&&n>max){
  if max>0{return nil,fmt.Errorf("expected 0..%d or unlimited",max)}
  return nil,fmt.Errorf("expected a non-negative integer or unlimited")
 }
 return &n,nil
}
func(c *Config) AutonomousTimeoutCapSeconds()int{
 if c==nil||c.FarmanAutonomousTimeoutSec==nil{return 600}
 return *c.FarmanAutonomousTimeoutSec
}
func(c *Config) FarmanResultWait()time.Duration{
 if c==nil||c.FarmanResultWaitSec==nil{return 30*time.Second}
 return time.Duration(*c.FarmanResultWaitSec)*time.Second
}
func(c *Config) FarmanOutputPageSize()int{
 if c==nil||c.FarmanOutputPageBytes==nil{return 16<<10}
 return *c.FarmanOutputPageBytes
}
func(c *Config) FarmanJobOutputCaptureBytes()int{
 if c==nil||c.FarmanJobOutputCaptureBytesValue==nil{return 1<<20}
 return *c.FarmanJobOutputCaptureBytesValue
}
