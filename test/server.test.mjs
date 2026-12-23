/* SPDX-License-Identifier: GPL-3.0-only */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { createApplication } from '../server.mjs';
import { DatabaseSync } from 'node:sqlite';
import limits from '../validation.js';

const credential = () => randomBytes(32).toString('hex');

async function start(dataDir) {
  const app = createApplication({ host: '127.0.0.1', port: 0, dataDir });
  await new Promise(resolve => app.server.listen(0, app.host, resolve));
  return app;
}

async function stop(app) {
  if (!app) return;
  await new Promise(resolve => {
    app.server.close(resolve);
    app.server.closeAllConnections();
  });
}

async function request(app, path, { method = 'GET', body, cookie, origin = app.origin, client = true } = {}) {
  const headers = {};
  if (cookie) headers.Cookie = cookie;
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    headers.Origin = origin;
    if (client) headers['X-Todo-Client'] = '1';
  }
  return fetch(`${app.origin}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
}

async function bootstrap(app, fingerprint) {
  const response = await request(app, '/api/session', { method: 'POST', body: { credential: fingerprint } });
  assert.ok(response.ok);
  const header = response.headers.get('set-cookie');
  assert.match(header, /HttpOnly/);
  assert.match(header, /SameSite=Strict/);
  const state = await response.json();
  return { state, cookie: header.split(';')[0] };
}

function update(app, cookie, revision, text) {
  return request(app, '/api/state', { method: 'PUT', cookie, body: { revision, text } });
}

test('UTF-8 limits, todo.txt metadata and file normalization', () => {
  assert.equal(limits.validateText(Array(64).fill('任务').join('\n')).ok, true);
  assert.equal(limits.validateText(Array(65).fill('任务').join('\n')).ok, false);
  assert.equal(limits.validateText(`(A) 2026-12-22 ${'字'.repeat(80)} +项目 @情境 due:2026-12-23`).ok, true);
  assert.equal(limits.validateText('字'.repeat(81)).ok, false);
  assert.equal(limits.validateText('a'.repeat(241)).ok, false);
  assert.equal(limits.validateText(Array(70).fill('字'.repeat(100)).join('\n'), { enforceLimits:false }).ok, true);
  assert.equal(limits.validateText('(b) 无效任务', { enforceLimits:false }).ok, false);
  assert.equal(limits.validateText('\uFEFF任务\r\n\r\n第二项').text, '任务\n\n第二项');
  assert.equal(limits.validateText('bad\u0000task').ok, false);
  const overFile = limits.validateText(' '.repeat(limits.MAX_TEXT_BYTES + 1));
  assert.equal(overFile.ok, false);
  assert.equal(overFile.issues[0].limit, true);
  assert.equal(limits.validateTemplates([{ id: 'a', name: '模板', text: Array(65).fill('任务').join('\n') }]).ok, false);
  assert.equal(limits.validateText('(a) 任务').ok, false);
  assert.equal(limits.validateText('(A)任务').ok, false);
  assert.equal(limits.validateText('2026-02-30 任务').ok, false);
  assert.equal(limits.validateText('任务 due:2026-02-29').ok, false);
  assert.equal(limits.validateText('任务 due:+2b').ok, false);
  assert.equal(limits.validateText('任务 t:+1w').ok, false);
  assert.equal(limits.validateText('2024-02-29 任务 due:2024-02-29 pri:A').ok, true);
  assert.equal(limits.validateText('x 2026-12-22 2026-12-21 完成任务 +工作').ok, true);
  assert.equal(limits.validateText('自由文本任务，允许普通句子').ok, true);
  const badLine = '(D) 2026-12-22 非法日期 due:2026-02-30 t:2026-13-01 rec:+0d';
  const badDates = limits.validateText(badLine);
  assert.equal(badDates.ok, false);
  assert.deepEqual(badDates.issues.map(item => item.message), [
    '截止日期「due:2026-02-30」无效，应为 due:YYYY-MM-DD',
    '阈值日期「t:2026-13-01」无效，应为 t:YYYY-MM-DD',
    '重复周期「rec:+0d」无效：重复间隔必须大于 0'
  ]);
  assert.equal('warnings' in badDates, false);
  assert.equal(limits.validateText(Array(65).fill('任务').join('\n')).issues[0].limit, true);
  assert.equal(limits.validateText('字'.repeat(81)).issues[0].limit, true);
  const soft = limits.validateText('任务 due: 2026-12-25 t: rec: +1w');
  assert.equal(soft.ok, false);
  assert.deepEqual(soft.issues.map(item => item.message), ['疑似残缺的字段 due:、t:、rec:，请补充值或改为普通文本']);
  assert.equal(limits.validateText('任务 rec:+0d').ok, false);
  assert.equal(limits.validateText('任务 rec:+0d').issues[0].message, '重复周期「rec:+0d」无效：重复间隔必须大于 0');
  assert.equal(limits.validateText('任务 rec:mon,wed,fri').ok, false);
  assert.match(limits.validateText('任务 rec:mon,wed,fri').issues[0].message, /当前仅支持 rec:\[\+\]数字\[单位\].*单个数字 0–7 表示每周几/);
  for (const value of ['0', '3', '7']) { const checked = limits.validateText(`任务 rec:${value}`); assert.equal(checked.ok, true); assert.deepEqual(checked.issues, []); }
  assert.equal(limits.validateText('任务 rec:8').ok, false);
  assert.equal(limits.validateText('任务 rec:8').issues[0].message, '重复周期「rec:8」无效：每周几应为 0–7，或附加单位 h/d/b/w/m/q/y');
  assert.equal(limits.validateText('任务 rec:1,3,5').ok, false);
  assert.match(limits.validateText('任务 rec:1,3,5').issues[0].message, /单个数字 0–7 表示每周几/);
  assert.deepEqual(badDates.issues.map(item => [item.start, item.end]), ['due:2026-02-30', 't:2026-13-01', 'rec:+0d'].map(token => { const start = badLine.indexOf(token); return [start, start + token.length]; }));
  const indented = limits.validateText('  (A) 2026-12-22 缩进任务 due:2026-02-30');
  assert.equal(indented.ok, false);
  assert.deepEqual(indented.issues.map(item => item.message), ['完成标记、优先级和前置日期必须从行首开始']);
  const contexts = [
    '2026-12-22 核对接口 https://api.example.com:8443/v2/auth?t=1&rec=1w +Backend_v2 @Dev-Ops due:2026-12-25 t:2026-12-22 rec:+1b',
    'x 2026-12-22 2026-12-20 修复(B)级告警并联系 ops@example.com +Infra @NOC due:2026-12-20 rec:+1w pri:A',
    '2026-12-22 带引号与冒号值 note:"Meeting at 14:30:00" meta:{"retry":true,"tag":"t:2026-12-25"} +Spec @QA',
    '2026-12-22 Markdown 与代码片段 `due:2026-12-31` **加粗** [链接](https://example.com) +Blog @Editor',
    'x 2026-12-22 2026-12-21 (C) 优先级出现在完成日期之后的非标行 +Legacy @Import pri:C'
  ];
  for (const line of contexts) {
    const checked = limits.validateText(line, { enforceLimits: false });
    assert.equal(checked.ok, true);
    assert.deepEqual(checked.issues, []);
  }
  for (const line of [
    '任务 `due:2026-02-30`',
    '任务 meta:{"tag":"t:2026-13-01"}',
    '任务 note:"due: 2026-02-30"',
    '任务 https://example.com/?t=2026-13-01'
  ]) {
    const checked = limits.validateText(line, { enforceLimits: false });
    assert.equal(checked.ok, true);
    assert.deepEqual(checked.issues, []);
  }
  const prose = limits.validateText('核对 https://api.example.com/v2/auth?t=1&rec=1w 联系 ops@example.com `due:2026-12-31` meta:{"tag":"t:2026-12-25"} note:"due: 2026-12-25"');
  assert.equal(prose.ok, true);
  assert.deepEqual(prose.issues, []);
  const dup = limits.validateText('任务 due:2026-12-23 due:2026-12-28 t:2026-12-27');
  assert.equal(dup.ok, false);
  assert.deepEqual(dup.issues.map(item => item.message), ['同一行出现多个「due:」字段，仅第一个生效', '阈值日期晚于截止日期']);
  for (const [value, expected] of [['+1w', true], ['3d', true], ['7', true], ['0', true], ['1,3,5', false], ['8', false], ['+0d', false], ['mon,wed,fri', false]]) assert.equal(limits.validRec(value), expected);
  const issues=limits.validateText('(b) bad\n2026-13-01 task\nvalid');
  assert.deepEqual(issues.issues.map(item=>item.line),[1,2]);
});

test('anonymous persistence, unique share links, authorization and server quotas', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'bento-todo-test-'));
  let app;
  try {
    app = await start(directory);
    const page = await request(app, '/');
    assert.equal(page.status, 200);
    const csp = page.headers.get('content-security-policy');
    assert.match(csp, /script-src 'self' 'nonce-/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
    const html = await page.text();
    assert.match(html, /<script nonce="[^"]+" src="\/validation\.js">/);
    assert.equal((await request(app, '/api/state')).status, 401);
    assert.equal((await request(app, '/api/session', { method: 'POST', body: { credential: 'bad' } })).status, 400);
    assert.equal((await request(app, '/api/session', { method: 'POST', body: { credential: credential() }, origin: 'https://example.invalid' })).status, 403);
    const fingerprint = credential();
    const alice = await bootstrap(app, fingerprint);
    const bob = await bootstrap(app, credential());
    assert.equal(alice.state.text, '');
    assert.match(alice.state.shortCode, /^[A-Za-z0-9]{8}$/);
    assert.match(alice.state.shortCode, /\d/);
    assert.match(alice.state.shortCode, /[A-Z]/);
    assert.match(alice.state.shortCode, /[a-z]/);
    assert.notEqual(alice.state.shortCode, bob.state.shortCode);
    assert.equal((await bootstrap(app, fingerprint)).state.shortCode, alice.state.shortCode);
    assert.equal((await update(app, alice.cookie, 0, Array(65).fill('任务').join('\n'))).status, 422);
    assert.equal((await update(app, alice.cookie, 0, '字'.repeat(81))).status, 422);
    assert.equal((await update(app, alice.cookie, 0, 'NUL\u0000')).status, 422);
    assert.equal((await update(app, alice.cookie, 0, '(b) 格式错误')).status, 422);
    assert.equal((await request(app, '/api/state', { method: 'PUT', cookie: alice.cookie, body: { revision: 0, text: '任务', templates: [{ id: 'x', name: '本地模板', text: '任务' }] } })).status, 400);
    const text = Array.from({ length: 64 }, (_, i) => i === 0 ? '<img src=x onerror=alert(1)> +安全' : `任务 ${i} ${'文字'.repeat(30)}`).join('\n');
    const valid = await update(app, alice.cookie, 0, text);
    assert.equal(valid.status, 200);
    assert.equal((await valid.json()).revision, 1);
    const conflict = await update(app, alice.cookie, 0, 'stale');
    assert.equal(conflict.status, 409);
    assert.equal((await conflict.json()).current.text, text);
    const isolated = await request(app, '/api/state', { cookie: bob.cookie });
    assert.equal((await isolated.json()).text, '');
    const publicState = await request(app, `/${alice.state.shortCode}`);
    assert.equal(publicState.headers.get('content-type'), 'text/plain; charset=utf-8');
    assert.equal(await publicState.text(), text);
    assert.equal((await request(app, `/${alice.state.shortCode}`, { method: 'PUT', body: { text: 'changed' }, cookie: bob.cookie })).status, 404);
    assert.equal((await request(app, '/api/share/'+alice.state.shortCode)).status, 404);
    const database=new DatabaseSync(join(directory,'todo.sqlite'),{readOnly:true});
    const stored=database.prepare('SELECT typeof(text) AS storage, length(text) AS bytes FROM owners WHERE code=?').get(alice.state.shortCode);
    assert.equal(stored.storage,'blob');assert.ok(stored.bytes<Buffer.byteLength(text));
    assert.equal(database.prepare('PRAGMA table_info(owners)').all().some(column=>column.name==='templates'),false);database.close();
    assert.equal((await update(app, null, 0, 'unauthorized')).status, 401);
    assert.equal((await request(app, '/api/state', { method: 'PUT', cookie: alice.cookie, body: { revision: 1, text: 'cross' }, origin: 'https://example.invalid' })).status, 403);
    assert.equal((await request(app, '/api/state', { method: 'PUT', cookie: alice.cookie, body: { revision: 1, text: 'missing header' }, client: false })).status, 403);
    await stop(app);
    app = await start(directory);
    const reopened = await bootstrap(app, fingerprint);
    assert.equal(reopened.state.shortCode, alice.state.shortCode);
    assert.equal(reopened.state.text, text);
    assert.equal('templates' in reopened.state,false);
    assert.equal(await (await request(app,`/${reopened.state.shortCode}`)).text(),text);
  } finally {
    await stop(app);
    await rm(directory, { recursive: true, force: true });
  }
});
