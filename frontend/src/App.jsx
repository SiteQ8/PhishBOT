import { useState, useEffect, useCallback } from 'react';
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer } from 'recharts';
import './app.css';

const API = process.env.REACT_APP_API_URL || 'http://localhost:3001';
const WORD = { phishing: 'Phishing', suspicious: 'Suspicious', clean: 'Clean' };
const KIND = { auto: 'Find out', url: 'Link', text: 'Text', email: 'Email' };
const COLOUR = { phishing: '#f39b57', suspicious: '#dcb665', line: '#7d8c9a', soft: '#bcc7d1', paper: '#242e38' };

// The API writes the time in UTC, as 2026-12-22 16:19:32
const when = (t) => new Date(t.replace(' ', 'T') + 'Z').toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' });

// What the API says when it refuses, or null when it does not answer at all
class Refused extends Error {}
const refusal = (err) => (err instanceof Refused ? err.message : null);

const apiFetch = async (path, opts = {}) => {
  const data = await fetch(`${API}${path}`, { headers: { 'Content-Type': 'application/json' }, ...opts }).then(r => r.json());
  if (!data.success) throw new Refused(data.error);
  return data;
};

function Verdict({ verdict, score }) {
  return <span className={`verdict ${verdict}`}>{WORD[verdict] || verdict} <span>{score}</span></span>;
}

function Signals({ list }) {
  if (!list?.length) return <p className="empty">Nothing suspicious was found.</p>;
  return (
    <ul className="signals">
      {list.map((s, i) => <li key={i}><span>{s.signal}</span><b>+{s.score || 0}</b></li>)}
    </ul>
  );
}

// ---- Scan ----

function Scanner() {
  const [input, setInput]     = useState('');
  const [type, setType]       = useState('auto');
  const [result, setResult]   = useState(null);
  const [loading, setLoading] = useState(false);
  const [failed, setFailed]   = useState('');

  async function scan(e) {
    e.preventDefault();
    if (!input.trim()) return;
    setLoading(true);
    setResult(null);
    setFailed('');
    try {
      setResult(await apiFetch('/api/scan', { method: 'POST', body: JSON.stringify({ input: input.trim(), type }) }));
    } catch (err) {
      setFailed(`Nothing was checked. ${refusal(err) || 'The API does not answer.'}`);
    } finally {
      setLoading(false);
    }
  }

  return (
    <>
      <form onSubmit={scan}>
        <h2>Check a link or a message</h2>
        <fieldset className="kinds">
          <legend>What is it?</legend>
          {Object.keys(KIND).map(t => (
            <label key={t}>
              <input type="radio" name="kind" checked={type === t} onChange={() => setType(t)} /> {KIND[t]}
            </label>
          ))}
        </fieldset>
        <textarea dir="auto" aria-label="Link or message" value={input} onChange={e => setInput(e.target.value)} placeholder="Paste a link, or the text of a message or an email" />
        <button className="btn" disabled={loading || !input.trim()}>{loading ? 'Checking…' : 'Check it'}</button>
      </form>

      {failed && <p className="said phishing" role="alert">{failed}</p>}

      {result && (
        <section className={`panel result ${result.verdict}`} aria-live="polite">
          <div>
            <p className="score">{result.score}</p>
            <p className="word">{WORD[result.verdict]}</p>
            <p className="meta">Read as {result.inputType === 'url' ? 'a link' : 'text'}, scan {result.id?.slice(0, 8)}</p>
          </div>
          <div>
            <h2>Where the score comes from</h2>
            <Signals list={result.signals} />
          </div>
        </section>
      )}
    </>
  );
}

// ---- Keywords ----

function Keywords() {
  const [keywords, setKeywords] = useState([]);
  const [loading, setLoading]   = useState(true);
  const [search, setSearch]     = useState('');
  const [newKw, setNewKw]       = useState({ keyword: '', category: 'general', severity: 'medium' });
  const [adding, setAdding]     = useState(false);
  const [msg, setMsg]           = useState(null);
  const [failed, setFailed]     = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    const qs = search ? `?search=${encodeURIComponent(search)}` : '';
    try {
      const data = await apiFetch(`/api/keywords${qs}`);
      setKeywords(data.keywords);
      setFailed(false);
    } catch {
      setKeywords([]);
      setFailed(true);
    }
    setLoading(false);
  }, [search]);

  useEffect(() => { load(); }, [load]);

  async function addKeyword(e) {
    e.preventDefault();
    if (!newKw.keyword.trim()) return;
    setAdding(true);
    try {
      const data = await apiFetch('/api/keywords', { method: 'POST', body: JSON.stringify(newKw) });
      setMsg({ kind: 'clean', text: data.added ? `Added “${newKw.keyword}”` : `“${newKw.keyword}” is already in the list` });
      setNewKw({ keyword: '', category: 'general', severity: 'medium' });
      load();
    } catch (err) {
      setMsg({ kind: 'phishing', text: `It was not added. ${refusal(err) || 'The API does not answer.'}` });
    }
    setAdding(false);
    setTimeout(() => setMsg(null), 5000);
  }

  async function deleteKw(id) {
    try {
      await apiFetch(`/api/keywords/${id}`, { method: 'DELETE' });
      setKeywords(prev => prev.filter(k => k.id !== id));
    } catch (err) {
      setMsg({ kind: 'phishing', text: `It was not deleted. ${refusal(err) || 'The API does not answer.'}` });
      setTimeout(() => setMsg(null), 5000);
    }
  }

  return (
    <>
      <form className="add" onSubmit={addKeyword}>
        <h2>Add a phrase</h2>
        <label>Phrase
          <input type="text" dir="auto" value={newKw.keyword} onChange={e => setNewKw(p => ({ ...p, keyword: e.target.value }))} />
        </label>
        <label>Category
          <select value={newKw.category} onChange={e => setNewKw(p => ({ ...p, category: e.target.value }))}>
            {['general', 'credential', 'urgency', 'financial', 'brand-abuse', 'scam'].map(c => <option key={c} value={c}>{c.replace('-', ' ')}</option>)}
          </select>
        </label>
        <label>Weight
          <select value={newKw.severity} onChange={e => setNewKw(p => ({ ...p, severity: e.target.value }))}>
            {[['low', 10], ['medium', 20], ['high', 30], ['critical', 45]].map(([s, n]) => <option key={s} value={s}>{s}, {n} points</option>)}
          </select>
        </label>
        <button className="btn" disabled={adding || !newKw.keyword.trim()}>Add</button>
      </form>
      {msg && <p className={`said ${msg.kind}`} role="status">{msg.text}</p>}

      <div className="listhead">
        <h2>{failed ? 'Your phrases' : `${keywords.length} ${keywords.length === 1 ? 'phrase' : 'phrases'}`}</h2>
        <input type="search" dir="auto" aria-label="Search the phrases" placeholder="Search" value={search} onChange={e => setSearch(e.target.value)} />
      </div>
      {loading ? <p className="empty">Loading…</p> : failed ? <p className="empty">The phrases did not arrive.</p> : keywords.length === 0 ? <p className="empty">{search ? 'No phrase matches.' : 'The list is empty.'}</p> : (
        <div className="scroll">
          <table className="phrases">
            <thead><tr><th>Phrase</th><th>Category</th><th>Weight</th><th className="r">Seen</th><th /></tr></thead>
            <tbody>
              {keywords.map(kw => (
                <tr key={kw.id}>
                  <td><bdi>{kw.keyword}</bdi></td><td>{kw.category.replace('-', ' ')}</td><td>{kw.severity}</td><td className="r"><span className="short">seen </span>{kw.hits}</td>
                  <td className="r"><button className="link" onClick={() => deleteKw(kw.id)} aria-label={`Delete ${kw.keyword}`}>Delete</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

// ---- Overview ----

function Dashboard() {
  const [summary, setSummary] = useState(null);
  const [failed, setFailed]   = useState(false);
  useEffect(() => { apiFetch('/api/logs/summary').then(setSummary).catch(() => setFailed(true)); }, []);
  if (!summary) return <p className="empty">{failed ? 'The figures did not arrive.' : 'Loading…'}</p>;

  const count = v => (summary.verdicts || []).find(x => x.verdict === v)?.count || 0;
  const n = { phishing: count('phishing'), suspicious: count('suspicious'), clean: count('clean') };
  const total = n.phishing + n.suspicious + n.clean;

  const byDay = {};
  for (const row of summary.daily || []) {
    if (!byDay[row.day]) byDay[row.day] = { day: row.day, phishing: 0, suspicious: 0, clean: 0 };
    byDay[row.day][row.verdict] = row.count;
  }
  const days = Object.values(byDay).slice(-14);

  return (
    <>
      <dl className="figures">
        <div><dt>Scans</dt><dd>{total}</dd></div>
        {Object.keys(n).map(v => <div key={v} className={v}><dt>{WORD[v]}</dt><dd>{n[v]}</dd></div>)}
      </dl>

      <div className="grid">
        <section className="block">
          <h2>Phishing and suspicious, last 14 days with scans</h2>
          <ResponsiveContainer width="100%" height={230}>
            <AreaChart data={days} margin={{ top: 8, right: 8, bottom: 0, left: -24 }}>
              <XAxis dataKey="day" tickFormatter={d => d.slice(8) + '/' + d.slice(5, 7)} tick={{ fill: COLOUR.soft, fontSize: 13 }} stroke={COLOUR.line} />
              <YAxis allowDecimals={false} tick={{ fill: COLOUR.soft, fontSize: 13 }} stroke={COLOUR.line} />
              <Tooltip contentStyle={{ background: COLOUR.paper, border: `1px solid ${COLOUR.line}`, borderRadius: 2 }} />
              <Area isAnimationActive={false} dataKey="phishing" name="Phishing" stroke={COLOUR.phishing} fill={COLOUR.phishing} fillOpacity={0.2} strokeWidth={2} />
              <Area isAnimationActive={false} dataKey="suspicious" name="Suspicious" stroke={COLOUR.suspicious} fill={COLOUR.suspicious} fillOpacity={0.2} strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
          <div className="keys"><span className="phishing"><b>Phishing</b></span><span className="suspicious"><b>Suspicious</b></span></div>
        </section>

        <section className="block">
          <h2>Phrases seen most</h2>
          {!(summary.topKeywords || []).some(k => k.hits) ? <p className="empty">None yet.</p> : (
            <ul className="rows">
              {summary.topKeywords.filter(k => k.hits).slice(0, 6).map(k => <li key={k.keyword}><span className="what" dir="auto">{k.keyword}</span><span className="num">{k.hits}</span></li>)}
            </ul>
          )}
        </section>

        <section className="block" style={{ gridColumn: '1 / -1' }}>
          <h2>Latest scans</h2>
          {!(summary.recentScans || []).length ? <p className="empty">Nothing scanned yet. Open Scan and paste a link.</p> : (
            <ul className="rows latest">
              {summary.recentScans.map(s => (
                <li key={s.id}><Verdict verdict={s.verdict} score={s.score} /><span className="what" dir="auto">{s.input}</span></li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </>
  );
}

// ---- Log ----

function Logs() {
  const [logs, setLogs]         = useState([]);
  const [loading, setLoading]   = useState(true);
  const [page, setPage]         = useState(1);
  const [total, setTotal]       = useState(0);
  const [verdict, setVerdict]   = useState('');
  const [expanded, setExpanded] = useState(null);
  const [failed, setFailed]     = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    const qs = [`page=${page}`, 'limit=15', verdict ? `verdict=${verdict}` : ''].filter(Boolean).join('&');
    try {
      const data = await apiFetch(`/api/logs?${qs}`);
      setLogs(data.logs);
      setTotal(data.total);
      setFailed(false);
    } catch {
      setLogs([]);
      setTotal(0);
      setFailed(true);
    }
    setLoading(false);
  }, [page, verdict]);

  useEffect(() => { load(); }, [load]);

  return (
    <>
      <div className="filters">
        {['', 'phishing', 'suspicious', 'clean'].map(v => (
          <button key={v} className={verdict === v ? 'on' : ''} aria-pressed={verdict === v} onClick={() => { setVerdict(v); setPage(1); }}>{WORD[v] || 'All'}</button>
        ))}
      </div>
      {loading ? <p className="empty">Loading…</p> : failed ? <p className="empty">The log did not arrive.</p> : logs.length === 0 ? <p className="empty">No scan here yet.</p> : (
        <ul className="rows log">
          {logs.map(log => (
            <li key={log.id}>
              <button className="open" aria-expanded={expanded === log.id} onClick={() => setExpanded(expanded === log.id ? null : log.id)}>
                <Verdict verdict={log.verdict} score={log.score} />
                <span className="what" dir="auto">{log.input}</span>
                <span className="num">{when(log.scanned_at)}</span>
              </button>
              {expanded === log.id && <div className="more"><p dir="auto">{log.input}</p><Signals list={log.signals} /></div>}
            </li>
          ))}
        </ul>
      )}
      <div className="pages">
        <button className="btn plain" onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}>Previous</button>
        <span>Page {page} of {Math.max(1, Math.ceil(total / 15))}</span>
        <button className="btn plain" onClick={() => setPage(p => p + 1)} disabled={page * 15 >= total}>Next</button>
      </div>
    </>
  );
}

// ---- How it works ----

const RULES = [
  ['Link', 'The part before the ending is one letter away from one of 20 brands, or two when the brand has six letters or more', 35],
  ['Link', 'The brand is written inside a longer name', 30],
  ['Link', 'Cyrillic letters in the link, and 20 more for any letter outside ASCII', 35],
  ['Link', 'An IP address where a name should be', 30],
  ['Link', 'One of 17 endings such as .tk, .top and .xyz', 25],
  ['Link', 'An @ sign in the link', 25],
  ['Link', 'login, signin, account, verify, secure or update in the link, as whole words or joined to another, as in securelogin', 20],
  ['Link', 'Encoded characters in the name of the host', 20],
  ['Link', 'Three levels of subdomain or more, many hyphens, a very long part, a link shortener, or a word such as prize', 15],
  ['Link', 'A server script with parameters, such as .php?', 10],
  ['Text', 'Asks for a card number or a social security number', 35],
  ['Text', 'Asks for bank details', 30],
  ['Text', 'Says the account is suspended, the password expires, or you have won', 25],
  ['Text', 'Presses you to act, to click now, to sign in here or to confirm who you are', 20],
  ['Text', 'Dear customer with no name, or a reminder not to share the password', 10],
  ['Both', 'A phrase from your own list, by its weight', '10 to 45'],
];

function HowItWorks() {
  return (
    <div className="how">
      <section>
        <h2>Every sign adds points</h2>
        <p>A scan adds up the signs it finds and stops at 100. From 35 the verdict is suspicious, from 70 it is phishing. A link whose site is on the allowlist is clean and nothing else is looked at.</p>
      </section>
      <section>
        <h2>The signs</h2>
        <div className="scroll">
          <table>
            <thead><tr><th>In</th><th>Sign</th><th className="r">Points</th></tr></thead>
            <tbody>{RULES.map(([where, sign, points]) => <tr key={sign}><td>{where}</td><td>{sign}</td><td className="r">{points}</td></tr>)}</tbody>
          </table>
        </div>
      </section>
      <section>
        <h2>Links inside a message</h2>
        <p>Up to five links in a text are scanned as links, and 60 percent of each score is added to the message.</p>
      </section>
      <section>
        <h2>Other ways in</h2>
        <p>Any program can post to /api/scan, or to /api/scan/bulk with up to 50 items. The Telegram bot does the same for the messages of a chat.</p>
      </section>
    </div>
  );
}

const TABS = { Overview: Dashboard, Scan: Scanner, Phrases: Keywords, Log: Logs, 'How it works': HowItWorks };

export default function App() {
  const [tab, setTab]       = useState('Overview');
  const [health, setHealth] = useState(null);
  const Page = TABS[tab];

  useEffect(() => {
    apiFetch('/api/health')
      .then(d => setHealth(d.success ? 'online' : 'offline'))
      .catch(() => setHealth('offline'));
  }, []);

  return (
    <>
      <header className="top">
        <div className="wrap">
          <div className="brand">
            <h1>PhishBOT</h1>
            <p>Checks links and messages for phishing</p>
          </div>
          <nav className="tabs" aria-label="Pages">
            {Object.keys(TABS).map(t => <button key={t} className={tab === t ? 'on' : ''} aria-current={tab === t ? 'page' : undefined} onClick={() => setTab(t)}>{t}</button>)}
          </nav>
        </div>
      </header>
      <main className="wrap page">
        {health === 'offline' && <p className="down" role="alert">The API does not answer at {API}. Start it with node server.js in the backend folder.</p>}
        <Page />
      </main>
      <footer className="wrap foot">By <a href="https://github.com/SiteQ8/PhishBOT">Ali AlEnezi</a></footer>
    </>
  );
}
