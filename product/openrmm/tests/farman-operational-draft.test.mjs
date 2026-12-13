import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

const src = await readFile(new URL('../src/screens-rmm2.jsx', import.meta.url), 'utf8');
const app = await readFile(new URL('../src/app.jsx', import.meta.url), 'utf8');
const start = src.indexOf('function farmanProtectOperationalDraft(');
const end = src.indexOf('if(typeof window', start);
assert.ok(start >= 0 && end > start);
const sandbox = {Event};
vm.createContext(sandbox);
vm.runInContext(src.slice(start, end), sandbox);

test('clean navigation is allowed without a confirmation', () => {
  const target = new EventTarget();
  target.confirm = () => assert.fail('clean form should not prompt');
  assert.equal(sandbox.farmanOperationalLeaveAllowed(target, 'discard?'), true);
});

test('pending changes can cancel navigation; confirmation allows departure', () => {
  const target = new EventTarget();
  let confirm = false;
  let prompts = 0;
  target.confirm = message => { assert.equal(message, 'discard?'); prompts++; return confirm; };
  const dispose = sandbox.farmanProtectOperationalDraft(target);
  assert.equal(sandbox.farmanOperationalLeaveAllowed(target, 'discard?'), false);
  confirm = true;
  assert.equal(sandbox.farmanOperationalLeaveAllowed(target, 'discard?'), true);
  assert.equal(prompts, 2);
  dispose();
  assert.equal(sandbox.farmanOperationalLeaveAllowed(target, 'discard?'), true);
  assert.equal(prompts, 2);
});

test('refresh and close request browser warning only while protected', () => {
  const target = new EventTarget();
  const dispose = sandbox.farmanProtectOperationalDraft(target);
  const event = () => { const e = new Event('beforeunload', {cancelable:true}); Object.defineProperty(e, 'returnValue', {value: true, writable: true}); return e; };
  const pending = event();
  assert.equal(target.dispatchEvent(pending), false);
  assert.equal(pending.returnValue, '');
  dispose();
  const clean = event();
  assert.equal(target.dispatchEvent(clean), true);
  assert.equal(clean.returnValue, true);
});

test('multiple mounted editors retain protection until all are clean', () => {
  const target = new EventTarget();
  target.confirm = () => false;
  const a = sandbox.farmanProtectOperationalDraft(target);
  const b = sandbox.farmanProtectOperationalDraft(target);
  a();
  assert.equal(sandbox.farmanOperationalLeaveAllowed(target, 'discard?'), false);
  b();
  assert.equal(sandbox.farmanOperationalLeaveAllowed(target, 'discard?'), true);
});

test('panel lifecycle and shell navigation are wired to the guard', () => {
  assert.match(src, /if\(!dirty&&!busy\)return;\s*return farmanProtectOperationalDraft\(window,busy\);\s*\},\[dirty,busy\]\)/);
  assert.match(app, /if\(window\.farmanOperationalLeaveAllowed\?\.\(\)===false\)return; setRoute/);
});

test('saving blocks console navigation without a discard prompt', () => {
  const target = new EventTarget();
  target.confirm = () => assert.fail('an in-flight save must not be discarded');
  const stop = sandbox.farmanProtectOperationalDraft(target,true);
  assert.equal(sandbox.farmanOperationalLeaveAllowed(target, 'discard?'), false);
  stop();
  assert.equal(sandbox.farmanOperationalLeaveAllowed(target, 'discard?'), true);
});

test('user-driven device, settings, group and logout transitions use the guard', async () => {
  const devices = await readFile(new URL('../src/screens-devices.jsx', import.meta.url), 'utf8');
  assert.match(devices, /onClose=\{closeDevice\} width="max-w-\[860px\]"/);
  assert.match(devices, /onChange=\{changeDeviceTab\}/);
  assert.match(devices, /onOpen=\{openDevice\}/);
  assert.match(src, /if\(sel===s.id&&selDept===g.id\)return; if\(window.farmanOperationalLeaveAllowed\?\.\(\)===false\)return;/);
  assert.match(src, /if\(window.farmanOperationalLeaveAllowed\?\.\(\)!==false\)setLimitsGroup/);
  assert.match(src, /tab!=='config'\|\|window.farmanOperationalLeaveAllowed\?\.\(\)!==false/);
  assert.match(app, /const logout = async \(\) => \{ if\(window.farmanOperationalLeaveAllowed\?\.\(\)===false\)return;/);
});
