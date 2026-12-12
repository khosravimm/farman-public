import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import {transformSync} from 'esbuild';
const src=await readFile(new URL('../src/screens-jobs.jsx',import.meta.url),'utf8');
// Include the real shared observation helper rather than stubbing it.
const helperStart=src.indexOf('function jobResultOverdue(');
const helperEnd=src.indexOf('function useDeviceMap(',helperStart);
assert.ok(helperStart>=0&&helperEnd>helperStart);
const part=src.slice(helperStart,helperEnd)+'\n'+src.slice(src.indexOf('function JobCard('),src.indexOf('// BatchCard groups'));
function harness(permissions,status='awaiting_approval',payload='{"operation":"mkdir","path":"synthetic"}',defaultOpen=true){
  const states=[];let cursor=0,tree;const calls=[];
  const sb={
    React:{createElement(type,props,...children){return {type,props:props||{},children};}},
    useAuth:()=>({can:p=>permissions.includes(p)}),
    useToast:()=>({success(){},error(){},info(){}}),
    useState(v){const i=cursor++;if(!(i in states))states[i]=v;return [states[i],v=>states[i]=typeof v==='function'?v(states[i]):v];},
    useRef:()=>({current:null}),useEffect(){},
    DESTRUCTIVE:/never-match-synthetic/,cx:(...v)=>v.filter(Boolean).join(' '),
    t:k=>k,fmtDuration:String,timeAgo:String,jobCreator:()=>'',jobApprover:()=>'',api:{approveJob:async id=>calls.push(id)},
    ...Object.fromEntries(['Card','Icon','OsIcon','StatusPill','CodeBlock','JobParams','JobVariables','OutputBlock','Button','Spinner','ConfirmDialog'].map(k=>[k,k]))
  };
  vm.createContext(sb);vm.runInContext(transformSync(part,{loader:'jsx'}).code,sb);
  const render=()=>{cursor=0;tree=sb.JobCard({job:{id:'fixture',type:'farman_workspace_action',created_by:'mcp:fixture',description:'synthetic',script:payload,status,timeout_sec:60,shell:''},device:{hostname:'fixture',os:'linux'},defaultOpen});};
  function find(pred){const out=[];function walk(node){if(!node||typeof node!=='object')return;if(pred(node))out.push(node);(node.children||[]).flat(Infinity).forEach(walk);}walk(tree);return out;}
  render();return {render,find,calls};
}
test('workspace operation review requires explicit RUN confirmation',async()=>{
 const ui=harness(['jobs.manage','devices.view','devices.files']);
 const b=ui.find(n=>n.type==='Button'&&n.children.includes('jobs.approveRun'))[0];assert.ok(b);
 b.props.onClick();ui.render();assert.equal(ui.calls.length,0);
 const d=ui.find(n=>n.type==='ConfirmDialog'&&n.props.open)[0];assert.ok(d);assert.equal(d.props.requireType,'RUN');assert.equal(d.props.title,'jobs.workspaceReviewTitle');
 await d.props.onConfirm();assert.deepEqual(ui.calls,['fixture']);
 const code=ui.find(n=>n.type==='CodeBlock')[0];assert.equal(code.props.shell,'json');assert.equal(code.props.dryRun,true);
});
test('workspace actions hide review controls without file permission and hide manual completion',()=>{
 const no=harness(['jobs.manage','devices.view']);assert.equal(no.find(n=>n.type==='Button'&&n.children.includes('jobs.approveRun')).length,0);
 const running=harness(['jobs.manage','devices.view','devices.files'],'running');
 assert.equal(running.find(n=>n.type==='Button'&&n.children.includes('jobs.markComplete')).length,0);
});

test('workspace summary exposes exact operation and relative targets even while collapsed',()=>{
 const payload=JSON.stringify({operation:'copy_file',path:'docs/source.txt',destination:'docs/dest.txt',expected_sha256:'a'.repeat(64)});
 const ui=harness(['jobs.manage','devices.view','devices.files'],'awaiting_approval',payload,false);
 for(const value of ['copy_file','docs/source.txt','docs/dest.txt']){
   assert.ok(ui.find(n=>n.type==='span'&&n.children.includes(value)).length,value);
 }
 assert.equal(ui.calls.length,0);
 assert.equal(ui.find(n=>n.type==='CodeBlock').length,0);
});
test('malformed workspace summary does not fabricate paths or remove raw review',()=>{
 const payload='{"operation":"copy_file","path":{"bad":true}}';
 const ui=harness(['jobs.manage','devices.view','devices.files'],'awaiting_approval',payload,true);
 assert.equal(ui.find(n=>n.type==='span'&&n.children.includes('jobs.workspacePath: ')).length,0);
 assert.equal(ui.find(n=>n.type==='CodeBlock')[0].props.code,payload);
 assert.equal(ui.calls.length,0);
});
