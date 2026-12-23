'use strict';
process.env.DB_PATH = ':memory:';

const test = require('node:test');
const assert = require('node:assert');
const { detect, words } = require('../detector');
const db = require('../db');

const names = (input, type) => detect(input, type).signals.map(s => s.signal);
const has = (input, part, type) => names(input, type).some(s => s.includes(part));

test('the allowlist covers a site and what is under it, whatever its ending', () => {
  for (const site of ['example.com.kw', 'status.example.org']) db.prepare('INSERT INTO allowlist (domain) VALUES (?)').run(site);
  const allowed = ['https://example.com.kw/login', 'https://portal.example.com.kw/login', 'https://www.example.com.kw', 'https://status.example.org/a', 'HTTPS://PORTAL.EXAMPLE.COM.KW/'];
  for (const link of allowed) assert.deepEqual(names(link), ['The site is on the allowlist'], link);
  const not = ['https://evil-example.com.kw/login', 'https://other.com.kw/login', 'https://example.org/login', 'https://example.com.kw.evil.tk/login'];
  for (const link of not) assert.ok(!has(link, 'allowlist'), link);
});

test('part of a word in a link is not the word', () => {
  for (const link of ['https://windows.example.org/', 'https://www.example.org/winter-freezer', 'https://www.example.org/disclaimer']) assert.ok(!has(link, 'prize'), link);
  for (const link of ['https://accounting.example.org/', 'https://www.example.org/insecure-by-design']) assert.ok(!has(link, 'login or verify'), link);
  for (const link of ['https://support.about.com/', 'https://www.example.org/shortage']) assert.ok(!has(link, 'shortener'), link);
  for (const link of ['https://www.purchase-orders.example.org/', 'https://pineapple.example.org/']) assert.ok(!has(link, 'brand'), link);
});

test('whole words still count, alone or joined to another', () => {
  for (const link of ['https://a.example.org/login', 'https://securelogin.example.org/', 'https://myaccount.example.org/', 'https://paypalupdate.example.org/', 'https://login2.example.org/']) assert.ok(has(link, 'login or verify'), link);
  for (const link of ['https://win-a-prize.example.org/', 'https://freegiftcard.example.org/']) assert.ok(has(link, 'prize'), link);
  assert.ok(has('https://t.co/abc', 'shortener') && has('https://www.bit.ly/abc', 'shortener'));
  assert.equal(detect('https://paypal-account-verify.tk/login').score, 90);
  assert.equal(detect('https://parcel-office.example@192.0.2.7/verify.php?id=4417').score, 85);      // the example in the README
});

test('no word of the lists is made of two others, so a long name is read quickly', () => {
  const all = [...words.SENSITIVE, ...words.LURES, ...words.GLUE, ...words.BRAND_DOMAINS];
  assert.equal(new Set(all).size, all.length);
  for (const w of all) assert.ok(!new RegExp(`^(?:${all.filter(x => x !== w).join('|')})+$`).test(w), w);
  const t = Date.now();
  detect('https://a.example.org/' + 'accountupdatelogin'.repeat(4000) + 'x');
  assert.ok(Date.now() - t < 1000);
});

test('the ending of a name is .com.kw, not .kw', () => {
  assert.ok(has('https://gooogle.com.kw/', 'One letter away'));
  assert.ok(!has('https://www.portal.sample.com.kw/', 'subdomain'));
  assert.ok(has('https://a.b.c.sample.com.kw/', '3 levels of subdomain'));
  assert.ok(has('HTTPS://SAMPLE.TK/', 'ending .tk'));
});

test('a short brand allows one wrong letter, a long one two', () => {
  assert.ok(has('https://ebey.com', 'One letter away') && has('https://micrsofft.com', 'Two letters away'));
  for (const link of ['https://etsy.com', 'https://chess.com', 'https://play.com']) assert.ok(!has(link, 'away from'), link);
});

test('an IP address counts in the place of the name only', () => {
  assert.ok(has('http://192.0.2.7/x', 'IP address') && has('http://3221225991/', 'IP address'));
  assert.ok(!has('https://docs.example.org/v/1.2.3.4/', 'IP address'));
});

test('part of a word in a message is not the word', () => {
  const innocent = [
    'Click here to know more about our winter offers', 'Your transaction is complete and no signature is required',
    'You won\'t believe the new timetable', 'The businessname field holds the name of the shop',
    'The embankment details are in the annex', 'Please sign in at reception, where you will find a map',
  ];
  for (const text of innocent) assert.deepEqual(names(text, 'text'), [], text);
  const lures = ['Click here now', 'Urgent: your action is needed', 'You won a car', 'Send me your SSN', 'Update your bank details', 'Please sign in here'];
  for (const text of lures) assert.equal(names(text, 'text').length, 1, text);
});

test('a phrase of the list counts as whole words, and an Arabic one also after a joined letter', () => {
  const add = db.prepare('INSERT INTO keywords (keyword, severity) VALUES (?, ?)');
  add.run('pin', 'low'); add.run('بطاقتك', 'low');
  const matched = (text) => detect(text, 'text').matchedKw;
  assert.deepEqual(matched('the shopping list'), []);
  assert.deepEqual(matched('send your PIN.'), ['pin']);
  assert.deepEqual(matched('حدث بيانات حسابك وبطاقتك الآن'), ['بطاقتك']);
});

test('the points listed for a message add up to its score', () => {
  const r = detect('Dear customer, see https://gooogle.tk/ today', 'text');
  assert.equal(r.signals.reduce((n, s) => n + s.score, 0), r.score);
  assert.equal(r.score, 10 + 36);
});
