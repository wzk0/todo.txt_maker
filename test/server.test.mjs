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
  assert.equal(limits.validateText(' '.repeat(limits.MAX_TEXT_BYTES + 1)).ok, false);
  assert.equal(limits.validateTemplates([{ id: 'a', name: '模板', text: Array(65).fill('任务').join('\n') }]).ok, false);
  assert.equal(limits.validateText('(a) 任务').ok, false);
  assert.equal(limits.validateText('(A)任务').ok, false);
  assert.equal(limits.validateText('2026-02-30 任务').ok, false);
  assert.equal(limits.validateText('任务 due:2026-02-29').ok, false);
  assert.equal(limits.validateText('2024-02-29 任务 due:2024-02-29 pri:A').ok, true);
  assert.equal(limits.validateText('x 2026-12-22 2026-12-21 完成任务 +工作').ok, true);
  assert.equal(limits.validateText('自由文本任务，允许普通句子').ok, true);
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
