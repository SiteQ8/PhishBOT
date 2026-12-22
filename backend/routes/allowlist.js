// routes/allowlist.js
const router = require('express').Router();
const { parse } = require('tldts');
const db     = require('../db');

// An ending such as com or com.kw belongs to everybody, so it cannot be on the list
const isSite = (host) => { const p = parse(host); return p.isIp || !!p.domain || !p.isIcann; };

// example.com.kw from what a person may paste: a link, a name with www, capitals
function siteName(text) {
  const s = String(text).trim();
  let host;
  try { host = new URL(/^https?:\/\//i.test(s) ? s : `https://${s}`).hostname.replace(/\.$/, ''); } catch { return null; }
  const short = host.replace(/^www\./, '');
  return [short, host].find(isSite) || null;
}

router.get('/', (req, res) => {
  const rows = db.prepare('SELECT * FROM allowlist ORDER BY added_at DESC').all();
  res.json({ success: true, count: rows.length, allowlist: rows });
});

router.post('/', (req, res) => {
  const { domain } = req.body;
  if (!domain) return res.status(400).json({ success: false, error: 'domain required' });
  const clean = siteName(domain);
  if (!clean) return res.status(400).json({ success: false, error: 'Not the name of a site' });
  try {
    db.prepare('INSERT INTO allowlist (domain) VALUES (?)').run(clean);
    res.status(201).json({ success: true, domain: clean });
  } catch {
    res.status(409).json({ success: false, error: 'Domain already allowlisted' });
  }
});

router.delete('/:id', (req, res) => {
  const r = db.prepare('DELETE FROM allowlist WHERE id = ?').run(req.params.id);
  if (!r.changes) return res.status(404).json({ success: false, error: 'Not found' });
  res.json({ success: true });
});

module.exports = router;
