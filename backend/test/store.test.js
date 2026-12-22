'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'phishbot-'));
process.env.DB_PATH = path.join(dir, 'data', 'phishbot.db');
const express = require('express');
const db = require('../db');
test.after(() => { db.close(); fs.rmSync(dir, { recursive: true, force: true }); });

test('the database is where DB_PATH says, and a deleted default does not come back', () => {
  assert.ok(fs.existsSync(process.env.DB_PATH));
  db.prepare("DELETE FROM allowlist WHERE domain = 'google.com'").run();
  db.prepare("DELETE FROM keywords WHERE keyword = 'wire transfer'").run();
  const count = "const db = require('./db'); console.log(db.prepare('SELECT (SELECT count(*) FROM allowlist) || (SELECT count(*) FROM keywords) AS n').get().n)";
  const again = execFileSync(process.execPath, ['-e', count], { cwd: path.join(__dirname, '..'), env: process.env }).toString().trim();
  assert.equal(again, '917');       // 9 of 10 sites, 17 of 18 phrases
});

test('Docker keeps the database on the volume', () => {
  const root = path.join(__dirname, '..', '..');
  const compose = fs.readFileSync(path.join(root, 'docker-compose.yml'), 'utf8');
  const [, volume] = compose.match(/phishbot_data:(\/\S+)/);
  const [, file] = compose.match(/DB_PATH: (\S+)/);
  assert.equal(path.posix.dirname(file), volume);
});

test('the allowlist takes the name of a site in any form and refuses an ending', async () => {
  const app = express().use(express.json()).use('/', require('../routes/allowlist'));
  const server = app.listen(0, '127.0.0.1');
  await new Promise(r => server.once('listening', r));
  const add = async (domain) => {
    const r = await fetch(`http://127.0.0.1:${server.address().port}/`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ domain }) });
    return [r.status, (await r.json()).domain];
  };
  try {
    assert.deepEqual(await add('https://www.Example.com.kw/login?x=1'), [201, 'example.com.kw']);
    assert.deepEqual(await add('www.gov.kw'), [201, 'www.gov.kw']);
    assert.deepEqual(await add('intranet'), [201, 'intranet']);
    assert.deepEqual(await add('192.0.2.7:8080'), [201, '192.0.2.7']);
    for (const bad of ['com.kw', 'https://gov.kw/', 'com', 'two words', '']) assert.equal((await add(bad))[0], 400, bad);
    assert.equal((await add('example.com.kw'))[0], 409);
  } finally { server.close(); }
});
