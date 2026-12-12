import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { transformSync } from 'esbuild';

const src=await readFile(new URL('../src/screens-devices.jsx',import.meta.url),'utf8');
const start=src.indexOf('function DeviceL4GrantStatus(');
const end=src.indexOf('function DeviceDetail(',start);
assert.ok(start>=0&&end>start);
const code=transformSync(src.slice(start,end),{loader:'jsx'}).code;
const h=(type,props,...children)=>({type,props:props||{},children});
function find(node,predicate){
  if(!node||typeof node!=='object')return undefined;
  if(predicate(node))return node;
  for(const c of (node.children||[]).flat(Infinity)){const hit=find(c,predicate);if(hit)return hit;}
}
function harness(){
  let cursor=0,tree,revoked=false,fail=false,env='restricted',enabled=false;
  const calls=[],states=[];
  const sandbox={
    React:{createElement:h}, Button:'Button', ConfirmDialog:'ConfirmDialog', t:k=>k,
    useEffect() {},
    useState(initial){const i=cursor++;if(!(i in states))states[i]=initial;return [states[i],v=>{states[i]=v}];},
    api:{
      async getL4Environment(id){calls.push(['getenv',id]);return {environment:env,assigned:env!=='restricted',stale:false,l4_enabled:enabled};},
      async setL4Environment(id,v){calls.push(['setenv',id,v]);env=v;enabled=false;return {environment:env,assigned:true,stale:false,l4_enabled:enabled};},
      async setL4Enabled(id,v){calls.push(['switch',id,v]);if(fail)throw new Error('denied');enabled=v;},
      async listL4GrantStatus(id,p){calls.push(['list',id,p]);return {grants:[{id:'g1',status:revoked?'revoked':'active',environment:'lab',operations:{observe_identity:true},expires_at:'2026-12-12T00:00:00Z',...(revoked?{revoked_at:'2026-12-11T00:00:00Z'}:{})}],truncated:false};},
      async issueL4RoutineGrant(...args){calls.push(['issueRoutine',...args]);if(fail)throw new Error('denied');return {id:'g1'};},
      async issueL4IdentityGrant(...args){calls.push(['issue',...args]);if(fail)throw new Error('denied');return {id:'g1'};},
      async revokeL4Grant(...args){calls.push(['revoke',...args]);if(fail)throw new Error('denied');revoked=true;}
    }
  };
  vm.createContext(sandbox);
  vm.runInContext(code,sandbox);
  function render(){cursor=0;tree=sandbox.DeviceL4GrantStatus({id:'d1'});return tree;}
  render();
  return {calls,render,fail(){fail=true},
    dialog(){return find(tree,n=>n.type==='ConfirmDialog'&&n.props.title==='l4.revoke');},
    async search(){find(find(tree,n=>n.type==='form'),n=>n.type==='input').props.onChange({target:{value:'p1'}});render();await find(tree,n=>n.type==='form').props.onSubmit({preventDefault(){}});render();},
    button(){return find(tree,n=>n.type==='Button'&&n.children.includes('l4.revoke'));},
    alert(){return find(tree,n=>n.props?.role==='alert');},
    envButton(label){return find(tree,n=>n.type==='Button'&&n.children.includes(label));},
    switchButton(){return find(tree,n=>n.props?.role==='switch');},
    envSelect(){return find(tree,n=>n.type==='select');},
    envDialog(){return find(tree,n=>n.type==='ConfirmDialog'&&n.props.title==='l4.assignEnvironment');},
    issueInput(label){return find(find(tree,n=>n.type==='label'&&n.children.includes(label)),n=>n.type==='input');},
    routineDialog(){return find(tree,n=>n.type==='ConfirmDialog'&&n.props.title==='l4.issueRoutine');},
    issueDialog(){return find(tree,n=>n.type==='ConfirmDialog'&&n.props.title==='l4.issueIdentity');}
  };
}
test('revocation requires confirmation, exact scope and refreshed server state',async()=>{
  const ui=harness();await ui.search();
  ui.button().props.onClick();ui.render();assert.equal(ui.dialog().props.open,true);
  ui.dialog().props.onClose();ui.render();assert.equal(ui.dialog().props.open,false);
  assert.deepEqual(ui.calls,[['list','d1','p1']]);
  ui.button().props.onClick();ui.render();await ui.dialog().props.onConfirm();ui.render();
  assert.deepEqual(ui.calls,[['list','d1','p1'],['revoke','d1','g1','p1','lab'],['list','d1','p1']]);
  assert.equal(ui.button(),undefined);
});
test('failed revocation hides stale snapshot and displays error',async()=>{
  const ui=harness();await ui.search();ui.fail();
  ui.button().props.onClick();ui.render();await ui.dialog().props.onConfirm();ui.render();
  assert.equal(ui.button(),undefined);assert.ok(ui.alert());
});

test('environment classification requires explicit confirmation and clears previous grant snapshot',async()=>{
  const ui=harness();await ui.search();
  await ui.envButton('l4.loadEnvironment').props.onClick();ui.render();
  ui.envSelect().props.onChange({target:{value:'lab'}});ui.render();
  ui.envButton('action.save').props.onClick();ui.render();
  assert.equal(ui.envDialog().props.open,true);
  ui.envDialog().props.onClose();ui.render();
  assert.deepEqual(ui.calls,[['list','d1','p1'],['getenv','d1']]);
  ui.envButton('action.save').props.onClick();ui.render();
  await ui.envDialog().props.onConfirm();ui.render();
  assert.deepEqual(ui.calls,[['list','d1','p1'],['getenv','d1'],['setenv','d1','lab']]);
  assert.equal(ui.button(),undefined);
  assert.equal(ui.envSelect().props.value,'lab');
});

test('identity issuance validates recipient and TTL, requires classification and confirmation, then refreshes exact principal',async()=>{
  const ui=harness(),uid='12345678-1234-1234-1234-123456789abc';
  const button=()=>ui.envButton('l4.issueIdentity');
  assert.equal(button().props.disabled,true);
  ui.issueInput('l4.recipientID').props.onChange({target:{value:uid}});ui.render();
  assert.equal(button().props.disabled,true);
  await ui.envButton('l4.loadEnvironment').props.onClick();ui.render();
  ui.envSelect().props.onChange({target:{value:'lab'}});ui.render();
  ui.envButton('action.save').props.onClick();ui.render();await ui.envDialog().props.onConfirm();ui.render();
  assert.equal(button().props.disabled,true);
  await ui.switchButton().props.onClick();ui.render();
  ui.issueInput('l4.ttlMinutes').props.onChange({target:{value:'1441'}});ui.render();
  assert.equal(button().props.disabled,true);
  ui.issueInput('l4.ttlMinutes').props.onChange({target:{value:'30'}});ui.render();
  assert.equal(button().props.disabled,false);
  button().props.onClick();ui.render();assert.equal(ui.issueDialog().props.open,true);
  ui.issueDialog().props.onClose();ui.render();
  assert.deepEqual(ui.calls,[['getenv','d1'],['setenv','d1','lab'],['switch','d1',true],['getenv','d1']]);
  button().props.onClick();ui.render();await ui.issueDialog().props.onConfirm();ui.render();
  assert.deepEqual(ui.calls,[['getenv','d1'],['setenv','d1','lab'],['switch','d1',true],['getenv','d1'],['issue','d1',uid,30],['list','d1','mcp:'+uid]]);
});

test('L4 switch reflects server state and does not allow unclassified enable',async()=>{
  const ui=harness();
  await ui.envButton('l4.loadEnvironment').props.onClick();ui.render();
  assert.equal(ui.switchButton().props.disabled,true);
  ui.envSelect().props.onChange({target:{value:'lab'}});ui.render();
  ui.envButton('action.save').props.onClick();ui.render();
  await ui.envDialog().props.onConfirm();ui.render();
  assert.equal(ui.switchButton().props['aria-checked'],false);
  await ui.switchButton().props.onClick();ui.render();
  assert.equal(ui.switchButton().props['aria-checked'],true);
  await ui.switchButton().props.onClick();ui.render();
  assert.equal(ui.switchButton().props['aria-checked'],false);
  ui.fail();await ui.switchButton().props.onClick();ui.render();
  assert.equal(ui.switchButton(),undefined);assert.ok(ui.alert());
});

test('owner can issue an exact released routine grant using existing L4 panel',async()=>{
  const ui=harness(),uid='12345678-1234-1234-1234-123456789abc',sid='abcdef12-1234-1234-1234-123456789abc';
  await ui.envButton('l4.loadEnvironment').props.onClick();ui.render();
  ui.envSelect().props.onChange({target:{value:'lab'}});ui.render();
  ui.envButton('action.save').props.onClick();ui.render();
  await ui.envDialog().props.onConfirm();ui.render();
  await ui.switchButton().props.onClick();ui.render();
  ui.issueInput('l4.recipientID').props.onChange({target:{value:uid}});ui.render();
  ui.issueInput('l4.routineID').props.onChange({target:{value:'bad'}});ui.render();
  assert.equal(ui.envButton('l4.issueRoutine').props.disabled,true);
  ui.issueInput('l4.routineID').props.onChange({target:{value:sid}});ui.render();
  ui.envButton('l4.issueRoutine').props.onClick();ui.render();
  const dialog=ui.routineDialog();
  assert.equal(dialog.props.open,true);
  await dialog.props.onConfirm();ui.render();
  assert.ok(ui.calls.some(x=>JSON.stringify(x)===JSON.stringify(['issueRoutine','d1',uid,sid,60])));
});
