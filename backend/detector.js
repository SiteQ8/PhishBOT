// detector.js: Core phishing detection engine
'use strict';

const { getDomain, getPublicSuffix } = require('tldts');
const db = require('./db');

// ── Helpers ──────────────────────────────────────────────────────────────────

function safeParseDomain(input) {
  const url = /^https?:\/\//i.test(input) ? input : `https://${input}`;
  let hostname;
  try {
    hostname = new URL(url).hostname;
  } catch {
    hostname = url.replace(/^https?:\/\//i, '').split(/[/?#]/)[0].slice(0, 253).toLowerCase();
  }
  return { hostname, full: url };
}

// The list may hold the site, or any part of a name above it: example.com.kw
// covers portal.example.com.kw.
function onAllowlist(hostname) {
  const labels = hostname.replace(/\.$/, '').split('.').slice(-127);
  const names  = labels.map((_, i) => labels.slice(i).join('.'));
  return !!db.prepare(`SELECT 1 FROM allowlist WHERE domain IN (${names.map(() => '?').join(',')})`).get(...names);
}

// Levenshtein distance for typosquat detection
function levenshtein(a, b) {
  const m = a.length, n = b.length;
  const dp = Array.from({ length: m + 1 }, (_, i) =>
    Array.from({ length: n + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  );
  for (let i = 1; i <= m; i++)
    for (let j = 1; j <= n; j++)
      dp[i][j] = a[i-1] === b[j-1]
        ? dp[i-1][j-1]
        : 1 + Math.min(dp[i-1][j], dp[i][j-1], dp[i-1][j-1]);
  return dp[m][n];
}

const BRAND_DOMAINS = [
  'paypal','google','apple','microsoft','amazon','netflix','facebook',
  'instagram','twitter','linkedin','chase','wellsfargo','bankofamerica',
  'citibank','hsbc','outlook','yahoo','dropbox','adobe','ebay',
];

// Ordinary words that happen to hold the name of a brand
const ORDINARY = /pineapple|grapple|snapple|purchase|steeplechase/g;

const SUSPICIOUS_TLDS = new Set([
  '.xyz','.top','.club','.work','.date','.gq','.tk','.ml','.ga',
  '.cf','.click','.download','.stream','.win','.bid','.loan','.review',
]);

const SHORTENERS = new Set([
  'bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','short.io','shorturl.at',
]);

// The words that count in a link, and the words often glued to them in the name of a
// phishing site. No word here is made of two others.
const SENSITIVE = ['login','signin','account','accounts','verify','secure','update','updates'];
const LURES     = ['free','win','winner','prize','prizes','gift','gifts','claim','lucky'];
const GLUE      = [
  'my','your','our','the','get','now','new','online','web','user','customer','client',
  'member','bank','banking','card','pay','payment','id','mail','email','app','support',
  'service','services','help','team','center','centre','portal','page','site','alert',
  'billing','confirm','password','security','verification','recovery','wallet','bonus',
  'cash','reward','rewards','offer','mobile','phone','official','access','unlock','reset',
];
const ANY_WORD = [...SENSITIVE, ...LURES, ...GLUE, ...BRAND_DOMAINS].join('|');
const oneOf = (words) => new RegExp(`^(?:${ANY_WORD})*(?:${words.join('|')})(?:${ANY_WORD})*$`);
const IS_SENSITIVE = oneOf(SENSITIVE);
const IS_LURE      = oneOf(LURES);

// login, or securelogin, but not the win in window or the account in accounting
function hasWord(link, re) {
  return link.toLowerCase().split(/[^a-z]+/).some(w => w && w.length <= 63 && re.test(w));
}

const URL_PATTERNS = [
  { re: /@/,                                              signal: 'An @ sign in the link',              score: 25 },
  { re: /[a-z0-9-]{40,}/i,                               signal: 'A very long part in the link',       score: 15 },
  { re: /https?:\/\/[^/]*%[0-9a-f]{2}/i,                 signal: 'Encoded characters in the name of the host', score: 20 },
  { re: /https?:\/\/[^/]+-[^/]+-[^/]+\./i,               signal: 'Many hyphens in the name',           score: 15 },
  { re: /\.(php|asp|aspx|cfm|cgi)\?/i,                   signal: 'A server script with parameters',    score: 10 },
  { re: /[а-яёА-ЯЁ\u0400-\u04FF]/,                       signal: 'Cyrillic letters in the link',       score: 35 },
  { re: /[^\x00-\x7F]/,                                   signal: 'Letters outside ASCII in the link',  score: 20 },
];

const TEXT_PATTERNS = [
  { re: /\burgent(ly)?\b.*\baction\b|\baction\b.*\brequired\b/i, signal: 'Presses for urgent action', score: 20 },
  { re: /\byour accounts?\b.*\bsuspen(d|ded|sion)\b|\bsuspen(d|ded|sion)\b.*\baccounts?\b/i, signal: 'Says the account is suspended', score: 25 },
  { re: /\bclick here\b.{0,20}\b(now|immediately)\b/i, signal: 'Presses for an immediate click', score: 20 },
  { re: /\bpasswords?\b.*\bexpir(e|es|ed|y|ing|ation)\b|\bexpir(e|es|ed|y|ing|ation)\b.*\bpasswords?\b/i, signal: 'Says the password expires', score: 25 },
  { re: /\bsocial security\b|\bssn\b/i,       signal: 'Asks for a social security number', score: 35 },
  { re: /\bcredit card\b.{0,20}\bnumbers?\b/i, signal: 'Asks for a card number',     score: 35 },
  { re: /\bbank(ing)?\b.*\bdetails\b|\brouting\b.*\bnumber\b/i, signal: 'Asks for bank details', score: 30 },
  { re: /\byou( have|['’]ve)? won\b(?!['’]t)|\byou are selected\b/i, signal: 'Says you have won', score: 25 },
  { re: /\b(confirm|verify)\b.*\bidentity\b/i, signal: 'Asks you to confirm who you are', score: 20 },
  { re: /\bdear (customer|user|member|client)\b/i, signal: 'Dear customer, with no name', score: 10 },
  { re: /\b(login|sign.?in)\b.{0,30}\b(link|here|below)\b/i, signal: 'Asks you to sign in through a link', score: 20 },
  { re: /\bdo not share\b.{0,20}\bpasswords?\b/i, signal: 'Reminder not to share the password', score: 10 },
];

// A phrase of the list counts as whole words. Arabic joins و and ال to the word after
// them, so an edge is only checked where the phrase begins or ends with a Latin letter.
function hasPhrase(text, phrase) {
  const latin = (c) => c !== undefined && /[a-z0-9]/.test(c);
  for (let i = phrase ? text.indexOf(phrase) : -1; i !== -1; i = text.indexOf(phrase, i + 1)) {
    const end = i + phrase.length;
    const cut = (latin(phrase[0]) && latin(text[i - 1])) || (latin(phrase[phrase.length - 1]) && latin(text[end]));
    if (!cut) return true;
  }
  return false;
}

// ── Main detection function ───────────────────────────────────────────────────

function detect(input, inputType = 'auto') {
  const type  = inputType === 'auto' ? guessType(input) : inputType;
  const signals     = [];
  const matchedKw   = [];
  let   score       = 0;

  // ── 1. Allowlist check (URL only) ──────────────────────────────────────
  if (type === 'url') {
    const { hostname } = safeParseDomain(input);
    if (onAllowlist(hostname)) {
      return buildResult(input, type, 'clean', 0, [{ signal: 'The site is on the allowlist', score: 0 }], []);
    }
  }

  // ── 2. URL structural analysis ────────────────────────────────────────
  if (type === 'url') {
    const { hostname, full } = safeParseDomain(input);
    const add = (signal, pts) => { signals.push({ signal, score: pts }); score += pts; };

    // Suspicious TLD
    const tld = '.' + hostname.split('.').pop().toLowerCase();
    if (SUSPICIOUS_TLDS.has(tld)) add(`The ending ${tld}`, 25);

    // Typosquatting, on what stands before the ending (.com, .com.kw)
    const bare     = hostname.replace(/^www\./, '');
    const ending   = '.' + (getPublicSuffix(hostname) || '');
    const namePart = bare.endsWith(ending) ? bare.slice(0, -ending.length) : bare;
    const branded  = namePart.replace(ORDINARY, '');
    for (const brand of BRAND_DOMAINS) {
      if (namePart !== brand && branded.includes(brand)) {
        add(`The brand ${brand} inside a longer name`, 30);
        break;
      }
      // Two letters away from ebay is any short word, so a short brand allows one
      const dist = levenshtein(namePart, brand);
      if (dist > 0 && dist <= (brand.length > 5 ? 2 : 1) && namePart.length > 3) {
        add(`${dist === 1 ? 'One letter' : 'Two letters'} away from the brand ${brand}`, 35);
        break;
      }
    }

    // Subdomain depth, above the site itself
    const site = getDomain(hostname);
    const subdomains = site ? hostname.split('.').length - site.split('.').length : 0;
    if (subdomains >= 3) add(`${subdomains} levels of subdomain`, 15);

    if (/\d{1,3}(\.\d{1,3}){3}/.test(hostname)) add('An IP address where a name should be', 30);

    for (const { re, signal, score: pts } of URL_PATTERNS) if (re.test(full)) add(signal, pts);

    if (hasWord(full, IS_SENSITIVE)) add('A word such as login or verify in the link', 20);
    if (hasWord(full, IS_LURE)) add('A word such as prize or gift in the link', 15);
    if (SHORTENERS.has(site)) add('A link shortener', 15);
  }

  // ── 3. Text / email body analysis ─────────────────────────────────────
  if (type === 'text' || type === 'email') {
    for (const { re, signal, score: pts } of TEXT_PATTERNS) {
      if (re.test(input)) {
        signals.push({ signal, score: pts });
        score += pts;
      }
    }

    // Embedded URL detection inside text
    const urlRe = /https?:\/\/[^\s"'<>]+/gi;
    const urls  = input.match(urlRe) || [];
    for (const u of urls.slice(0, 5)) {
      const pts = Math.round(detect(u, 'url').score * 0.6);
      if (pts > 0) {
        signals.push({ signal: `The link inside it: ${u.slice(0, 60)}`, score: pts });
        score += pts;
      }
    }
  }

  // ── 4. Keyword database matching ──────────────────────────────────────
  const allKw = db.prepare('SELECT id, keyword, severity FROM keywords').all();
  const lower  = input.toLowerCase();
  const sevScore = { low: 10, medium: 20, high: 30, critical: 45 };

  for (const { id, keyword, severity } of allKw) {
    if (hasPhrase(lower, keyword.toLowerCase())) {
      matchedKw.push(keyword);
      const pts = sevScore[severity] || 20;
      signals.push({ signal: `“${keyword}” from your own list, ${severity}`, score: pts });
      score += pts;
      db.prepare('UPDATE keywords SET hits = hits + 1 WHERE id = ?').run(id);
    }
  }

  // ── 5. Verdict ─────────────────────────────────────────────────────────
  const verdict = score >= 70 ? 'phishing' : score >= 35 ? 'suspicious' : 'clean';
  return buildResult(input, type, verdict, Math.min(score, 100), signals, matchedKw);
}

function guessType(input) {
  if (/^https?:\/\//i.test(input) || /^[a-z0-9-]+\.[a-z]{2,}/i.test(input)) return 'url';
  if (input.includes('\n') || input.length > 200) return 'text';
  return 'text';
}

function buildResult(input, type, verdict, score, signals, matchedKw) {
  return { input: input.slice(0, 500), inputType: type, verdict, score, signals, matchedKw };
}

module.exports = { detect, words: { SENSITIVE, LURES, GLUE, BRAND_DOMAINS } };
