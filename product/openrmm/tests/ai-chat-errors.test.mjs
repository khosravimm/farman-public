import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import test from 'node:test';

const src = await readFile(new URL('../src/screens-chat.jsx', import.meta.url), 'utf8');

test('AI Chat surfaces provider failures instead of silently clearing the working state', () => {
  assert.match(src, /const toast = useToast\(\);[\s\S]*?const \[sendError, setSendError\] = useState\(''\);/);
  assert.match(src, /catch \(e\) \{\s*const message = e\?\.message \|\| t\('common\.failed'\);\s*setSendError\(message\);\s*toast\.error\(t\('common\.failed'\), message\);/);
  assert.match(src, /role="alert"[\s\S]*?\{sendError\}/);
});

test('Dashboard Ask-AI handoff also reports session/send failures', () => {
  assert.match(src, /api\.createSession\(prompt\.slice\(0, 48\)\)[\s\S]*?setTimeout\(\(\) => api\.sendMessage\(s\.id, prompt\)\.catch\(\(e\) => toast\.error\(t\('common\.failed'\), e\.message\)\), 120\)[\s\S]*?\.catch\(\(e\) => toast\.error\(t\('common\.failed'\), e\.message\)\)/);
});

[executed on device: lab-farman (1e27526f-7012-4c0b-a188-9b7c434a2f51)]