import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { transformSync } from 'esbuild';

const screens = await Promise.all([
  readFile(new URL('../src/screens-devices.jsx', import.meta.url), 'utf8'),
  readFile(new URL('../src/screens-rmm2.jsx', import.meta.url), 'utf8'),
]);
const segment = (source, start, end) => {
  const a=source.indexOf(start),b=source.indexOf(end,a+start.length);
  assert.ok(a>=0&&b>a,'component boundaries present');
  return transformSync(source.slice(a,b),{loader:'jsx'}).code;
};
const deviceCode=segment(screens[0],'function SimpleL4DeviceCard(','function DeviceL4GrantStatus(');
const usersCode=segment(screens[1],'function L4SimpleUsersPanel()','// LanguagePicker sits on the personal tab');
const h=(type,props,...children)=>({type,props:props||{},children});
const all=(node,predicate,out=[])=>{
  if (!node||typeof node!=='object')return out;
  if (predicate(node))out.push(node);
  for(const child of (node.children||[]).flat(Infinity))all(child,predicate,out);
  return out;
};
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function fixture(code,api,id='device'){
  let cursor=0,effect=null,initialized=false,tree;
  const states=[];
  const toast=[];
  const sandbox={
    React:{createElement:h},
    Card:'Card',Icon:'Icon',Button:'Button',
    t:k=>k,
    useToast:()=>({success:(...a)=>toast.push(a),error:(...a)=>toast.push(a)}),
    api,
    useEffect(fn){if(!initialized&&effect===null)effect=fn;},
    useState(initial){
      const i=cursor++;
      if(!(i in states))states[i]=initial;
      return [states[i],v=>{states[i]=typeof v==='function'?v(states[i]):v;}];
    },
  };
  vm.createContext(sandbox);vm.runInContext(code,sandbox);
  const name=code.includes('function SimpleL4DeviceCard')?'SimpleL4DeviceCard':'L4SimpleUsersPanel';
  const render=()=>{cursor=0;tree=sandbox[name]({id});return tree;};
  const mount=async()=>{render();effect?.();initialized=true;await tick();render();return tree;};
  return {render,mount,toast,find:p=>all(tree,p)[0],all:p=>all(tree,p)};
}
test('owner can enable a device in one checkbox action with Unlimited selected',async()=>{
  const calls=[];let enabled=false;
  const api={
    getSimpleL4Device:async()=>({policy:{enabled,unlimited:true},environment:{l4_enabled:enabled}}),
    setSimpleL4Device:async(id,p)=>{
      calls.push([id,p]);enabled=p.enabled;
      return {policy:{...p},environment:{l4_enabled:enabled}};
    },
  };
  const ui=fixture(deviceCode,api,'lab-ai');await ui.mount();
  const checkbox=()=>ui.find(n=>n.type==='input'&&n.props.type==='checkbox');
  assert.equal(checkbox().props.checked,false);
  const select=ui.find(n=>n.type==='select');
  assert.equal(select.props.value,'unlimited');
  await checkbox().props.onChange({target:{checked:true}});ui.render();
  assert.equal(checkbox().props.checked,true);
  assert.deepEqual(JSON.parse(JSON.stringify(calls[0])),['lab-ai',{enabled:true,unlimited:true,duration_minutes:0}]);
  const duration=ui.find(n=>n.type==='select');
  duration.props.onChange({target:{value:'10080'}});
  await tick();ui.render();
  assert.deepEqual(JSON.parse(JSON.stringify(calls[1])),['lab-ai',{enabled:true,unlimited:false,duration_minutes:10080}]);
  await checkbox().props.onChange({target:{checked:false}});ui.render();
  assert.equal(checkbox().props.checked,false);
  assert.equal(calls[2][1].enabled,false);
});

test('username selection is human-readable, supports multiple accounts and saves one policy',async()=>{
  const calls=[];
  const accounts={users:[
    {id:'12345678-1234-1234-1234-123456789abc',username:'operator-a',role:'admin'},
    {id:'22345678-1234-1234-1234-123456789abc',username:'operator-b',role:'admin'},
    {id:'32345678-1234-1234-1234-123456789abc',username:'disabled-user',role:'admin',disabled_at:'2026-01-01'}
  ]};
  const api={
    listUsers:async()=>accounts,
    getSimpleL4Users:async()=>({user_ids:[accounts.users[0].id],configured:true}),
    setSimpleL4Users:async ids=>{calls.push(ids);return {user_ids:ids,configured:true};},
  };
  const ui=fixture(usersCode,api);await ui.mount();
  const checkboxes=()=>ui.all(n=>n.type==='input'&&n.props.type==='checkbox');
  assert.equal(checkboxes().length,2,'disabled accounts must not be newly selectable');
  assert.equal(checkboxes()[0].props.checked,true);
  assert.equal(checkboxes()[1].props.checked,false);
  checkboxes()[1].props.onChange({target:{checked:true}});ui.render();
  assert.equal(checkboxes()[1].props.checked,true);
  const save=ui.find(n=>n.type==='Button'&&n.children.includes('action.save'));
  await save.props.onClick();ui.render();
  assert.deepEqual(Array.from(calls[0]).sort(),[accounts.users[0].id,accounts.users[1].id].sort());
});
