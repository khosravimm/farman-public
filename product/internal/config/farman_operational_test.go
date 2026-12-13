package config
import ("testing";"time")
func TestFarmanOperationalOptions(t *testing.T){
 for _,raw:=range []string{"0","unlimited"," Unlimited "}{v,e:=parseFarmanOperationalOption(raw,86400);if e!=nil||v==nil||*v!=0{t.Fatal(raw,v,e)}}
 for _,raw:=range []string{"-1","86401","abc","1.5"}{if _,e:=parseFarmanOperationalOption(raw,86400);e==nil{t.Fatal(raw)}}
 v,e:=parseFarmanOperationalOption("",86400);if e!=nil||v!=nil{t.Fatal(v,e)}
 var c *Config
 if c.AutonomousTimeoutCapSeconds()!=600||c.FarmanResultWait()!=30*time.Second||c.FarmanOutputPageSize()!=16384{t.Fatal("defaults")}
 zero:=0;c=&Config{FarmanAutonomousTimeoutSec:&zero,FarmanResultWaitSec:&zero,FarmanOutputPageBytes:&zero}
 if c.AutonomousTimeoutCapSeconds()!=0||c.FarmanResultWait()!=0||c.FarmanOutputPageSize()!=0{t.Fatal("unlimited")}
}
