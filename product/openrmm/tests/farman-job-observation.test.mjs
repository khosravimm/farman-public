import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
const src=await readFile(new URL('../src/screens-jobs.jsx',import.meta.url),'utf8');
const start=src.indexOf('function jobResultOverdue('),end=src.indexOf('function useDeviceMap(',start);
assert.ok(start>=0&&end>start);
const sandbox={};vm.createContext(sandbox);vm.runInContext(src.slice(start,end),sandbox);
const now=Date.parse('2026-12-11T17:00:00Z');
const job=(status,elapsed,timeout=30)=>({status,updated_at:new Date(now-elapsed*1000).toISOString(),timeout_sec:timeout});
test('job result overdue is a display observation, not a terminal outcome',()=>{
  for(const status of ['sent','running']){
    assert.equal(sandbox.jobResultOverdue(job(status,60),now),true);
    assert.equal(sandbox.jobResultOverdue(job(status,59),now),false);
  }
  for(const status of ['pending','awaiting_approval','completed','failed','rejected']){
    assert.equal(sandbox.jobResultOverdue(job(status,3600),now),false);
  }
  assert.equal(sandbox.jobResultOverdue(job('sent',-1),now),false);
  assert.equal(sandbox.jobResultOverdue(job('sent',3600,-1),now),false);
  assert.equal(sandbox.jobResultOverdue(job('sent',629,0),now),false);
  assert.equal(sandbox.jobResultOverdue(job('sent',630,0),now),false);
  assert.equal(sandbox.jobResultOverdue(job('sent',86400,0),now),false);
  assert.equal(sandbox.jobResultOverdue({status:'sent',updated_at:'invalid'},now),false);
  const j=job('sent',120);const snapshot=JSON.stringify(j);
  assert.equal(sandbox.jobResultOverdue(j,now),true);assert.equal(JSON.stringify(j),snapshot);
});
test('single and batch job views expose overdue notice and retain actual status',()=>{
  assert.match(src,/resultOverdue && <span/);
  assert.match(src,/pulse=\{!resultOverdue\}/);
  assert.match(src,/jobResultOverdue\(j\) && <span/);
  assert.match(src,/status=\{job.status\}/);
});
