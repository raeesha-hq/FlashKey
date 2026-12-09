"use strict";

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { createClient } = require("@libsql/client");

const PUBLIC_DIR = path.join(__dirname, "..", "public");
const DATA_DIR = path.join(__dirname, "..", "data");
const SESSION_DAYS = 30;
const SESSION_MS = SESSION_DAYS * 24 * 60 * 60 * 1000;

// DB
const REMOTE = !!process.env.TURSO_DATABASE_URL;
if (!REMOTE) { try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch (e) {} }
const db = createClient({
  url: process.env.TURSO_DATABASE_URL || ("file:" + path.join(DATA_DIR, "flashkey.db")),
  authToken: process.env.TURSO_AUTH_TOKEN
});

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL, pw TEXT NOT NULL, created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS cards (
    id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, word TEXT NOT NULL,
    data TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE(user_id, word)
  );
  CREATE TABLE IF NOT EXISTS history (
    user_id INTEGER NOT NULL, word TEXT NOT NULL, data TEXT NOT NULL,
    at INTEGER NOT NULL, PRIMARY KEY(user_id, word)
  );
  CREATE TABLE IF NOT EXISTS quiz (user_id INTEGER PRIMARY KEY, data TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS word_cache (word TEXT PRIMARY KEY, data TEXT NOT NULL, at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS drafts (
    id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, prompt TEXT, text TEXT,
    feedback TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS speak_sessions (
    id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, mode TEXT, prompt TEXT,
    transcript TEXT, analysis TEXT, score INTEGER, at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS activity (
    user_id INTEGER NOT NULL, day TEXT NOT NULL, counts TEXT NOT NULL,
    PRIMARY KEY(user_id, day)
  );
`;
let _init;
function ready() {
  if (!_init) _init = db.executeMultiple(SCHEMA).catch((e) => { _init = null; throw e; });
  return _init;
}

async function one(sql, ...args) { const r = await db.execute({ sql, args }); return r.rows[0]; }
async function many(sql, ...args) { const r = await db.execute({ sql, args }); return r.rows; }
async function run(sql, ...args) {
  const r = await db.execute({ sql, args });
  return { changes: Number(r.rowsAffected || 0), lastInsertRowid: r.lastInsertRowid == null ? null : Number(r.lastInsertRowid) };
}

// auth helpers
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return "scrypt$" + salt.toString("hex") + "$" + hash.toString("hex");
}
function verifyPassword(password, stored) {
  try {
    const [, saltHex, hashHex] = String(stored).split("$");
    const hash = Buffer.from(hashHex, "hex");
    const test = crypto.scryptSync(password, Buffer.from(saltHex, "hex"), 64);
    return hash.length === test.length && crypto.timingSafeEqual(hash, test);
  } catch (e) { return false; }
}
function newToken() { return crypto.randomBytes(32).toString("hex"); }

async function createSession(userId) {
  const token = newToken();
  const now = Date.now();
  await run("INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
    token, userId, now, now + SESSION_MS);
  return token;
}
async function userForToken(token) {
  if (!token) return null;
  const row = await one(
    "SELECT u.id, u.email, u.name, u.created_at, s.expires_at " +
    "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?", token);
  if (!row) return null;
  if (Number(row.expires_at) < Date.now()) { await run("DELETE FROM sessions WHERE token = ?", token); return null; }
  return { id: Number(row.id), email: row.email, name: row.name, createdAt: new Date(Number(row.created_at)).toISOString() };
}

const attempts = new Map();
function rateLimited(ip) {
  const now = Date.now();
  const rec = attempts.get(ip) || { count: 0, reset: now + 15 * 60 * 1000 };
  if (now > rec.reset) { rec.count = 0; rec.reset = now + 15 * 60 * 1000; }
  rec.count++;
  attempts.set(ip, rec);
  return rec.count > 30;
}

// http helpers
const MIME = {
  ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8", ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".ico": "image/x-icon"
};
function send(res, status, body, headers) {
  const h = Object.assign({ "Content-Type": "application/json; charset=utf-8" }, headers || {});
  const payload = typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  res.writeHead(status, h);
  res.end(payload);
}
function sendJSON(res, status, obj, headers) { send(res, status, JSON.stringify(obj), headers); }
function parseCookies(req) {
  const out = {};
  (req.headers.cookie || "").split(";").forEach((p) => {
    const i = p.indexOf("=");
    if (i > -1) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function readBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (c) => { data += c; if (data.length > 1_000_000) { req.destroy(); resolve({}); } });
    req.on("end", () => { if (!data) return resolve({}); try { resolve(JSON.parse(data)); } catch (e) { resolve({}); } });
    req.on("error", () => resolve({}));
  });
}
function sessionCookie(token) {
  return `sid=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${Math.floor(SESSION_MS / 1000)}`;
}
const clearCookie = "sid=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0";

// static files
function serveStatic(req, res, urlPath) {
  let rel = decodeURIComponent(urlPath.split("?")[0]);
  if (rel === "/") rel = "/index.html";
  const full = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!full.startsWith(PUBLIC_DIR)) return send(res, 403, "Forbidden", { "Content-Type": "text/plain" });
  fs.readFile(full, (err, buf) => {
    if (err) {
      return fs.readFile(path.join(PUBLIC_DIR, "index.html"), (e2, idx) => {
        if (e2) return send(res, 404, "Not found", { "Content-Type": "text/plain" });
        send(res, 200, idx, { "Content-Type": MIME[".html"] });
      });
    }
    send(res, 200, buf, { "Content-Type": MIME[path.extname(full)] || "application/octet-stream" });
  });
}

// external lookups
const CACHE_TTL = 1000 * 60 * 60 * 24 * 30;
const CACHE_V = 9;
async function fetchWithTimeout(url, ms, opts) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  try { return await fetch(url, Object.assign({ signal: ctrl.signal }, opts || {})); }
  finally { clearTimeout(t); }
}
function stripHTML(s) {
  return String(s == null ? "" : s)
    .replace(/<(style|script)\b[^>]*>[\s\S]*?<\/\1>/gi, "")
    .replace(/<[^>]*>/g, "")
    .replace(/[.#][\w-]+(?:[\s>+~][.#]?[\w-]+)*\s*\{[^{}]*\}/g, "")
    .replace(/&[a-z]+;/gi, " ")
    .replace(/\s+/g, " ").trim();
}
function uniq(arr) {
  const seen = new Set(), out = [];
  (arr || []).forEach((s) => { s = String(s || "").trim(); const k = s.toLowerCase(); if (s && !seen.has(k)) { seen.add(k); out.push(s); } });
  return out;
}
function wordRe(word) {
  const w = word.toLowerCase().trim();
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const stem = (s) => (s.length > 4 ? s.slice(0, s.length - 2) : s);
  if (/\s/.test(w)) {
    return new RegExp("^" + w.split(/\s+/).map((p) => "(?=.*\\b" + esc(stem(p)) + ")").join(""), "i");
  }
  return new RegExp("\\b" + esc(stem(w)), "i");
}
function goodSentence(t, re) {
  return t.length >= 20 && t.length <= 165 && t.split(/\s+/).length >= 4 && /[.?!"]$/.test(t) && re.test(t);
}
async function tatoebaExamples(word) {
  try {
    const r = await fetchWithTimeout("https://api.tatoeba.org/unstable/sentences?lang=eng&sort=relevance&limit=16&q=" + encodeURIComponent(word), 4500);
    if (!r.ok) return [];
    const j = await r.json();
    const re = wordRe(word);
    return (j.data || []).map((s) => (s.text || "").replace(/\s+/g, " ").trim()).filter((t) => goodSentence(t, re)).slice(0, 6);
  } catch (e) { return []; }
}
async function dictLookup(word, ms) {
  const r = await fetchWithTimeout("https://api.dictionaryapi.dev/api/v2/entries/en/" + encodeURIComponent(word), ms || 2500);
  if (r.status === 404) throw new Error("notfound");
  if (!r.ok) throw new Error("bad");
  const data = await r.json();
  const entry = { word, phonetic: "", audio: "", meanings: [], examples: [], source: "Dictionary API" };
  const perPos = {};
  (data || []).forEach((item) => {
    if (!entry.phonetic && item.phonetic) entry.phonetic = item.phonetic;
    (item.phonetics || []).forEach((p) => {
      if (!entry.phonetic && p.text) entry.phonetic = p.text;
      if (!entry.audio && p.audio) entry.audio = p.audio;
    });
    (item.meanings || []).forEach((m) => {
      const pos = m.partOfSpeech || "";
      (m.definitions || []).forEach((d) => {
        if (d.definition) addSense(perPos, pos, d.definition);
        if (d.example) entry.examples.push(d.example);
      });
    });
  });
  entry.meanings = flattenSenses(perPos);
  if (!entry.meanings.length) throw new Error("notfound");
  entry.examples = uniq(entry.examples).slice(0, 8);
  return entry;
}
const JUNK_SENSE = /\b(ISO 639|ISO 15924|ISO 3166|ISO 4217|language code|script code|currency code|country code|Unicode)\b/i;
const NARROW_LABEL = /\b(botany|zoology|mycology|entomology|ornithology|ecology|anatomy|physiology|pathology|chemistry|physics|geology|mineralogy|astronomy|nautical|maritime|heraldry|falconry|cricket|snooker|billiards|numismatics|philately|linguistics|grammar|phonetics|computing|computer graphics|programming|construction|law|legal|medicine|medical|military|obsolete|archaic|dated|historical|dialectal|dialect|proscribed|rare|nonstandard)\b/i;
function senseIsNarrow(def) {
  const m = String(def).match(/^\(([^)]*)\)/);
  return !!(m && NARROW_LABEL.test(m[1]));
}
const MAX_SIMPLE_WORDS = 18;
function senseIsLong(def) {
  return String(def).replace(/^\([^)]*\)\s*/, "").split(/\s+/).length > MAX_SIMPLE_WORDS;
}
const RAW_SENSE_POOL = 6;
const KEEP_PER_POS = 2;
function addSense(perPos, pos, def) {
  def = String(def).trim();
  if (!def || JUNK_SENSE.test(def)) return;
  const list = perPos[pos] || (perPos[pos] = []);
  if (list.length >= RAW_SENSE_POOL) return;
  const key = (s) => s.toLowerCase().replace(/[^a-z ]/g, "").split(/\s+/).filter((w) => w.length > 3);
  const a = new Set(key(def));
  for (const existing of list) {
    const b = key(existing.def);
    const overlap = b.filter((w) => a.has(w)).length;
    if (b.length && overlap / b.length > 0.5) return;
  }
  list.push({ def, narrow: senseIsNarrow(def), long: senseIsLong(def) });
}
function rankSenses(list) {
  const score = (s) => (s.long ? 2 : 0) + (s.narrow ? 1 : 0);
  const ranked = list.slice().sort((a, b) => score(a) - score(b));
  return (ranked.length ? ranked : list).map((s) => s.def);
}
function flattenSenses(perPos) {
  const ranked = {};
  for (const pos of Object.keys(perPos)) ranked[pos] = rankSenses(perPos[pos]).slice(0, KEEP_PER_POS);
  const posList = Object.keys(ranked);
  const total = posList.reduce((n, p) => n + ranked[p].length, 0);
  const out = [];
  if (total <= 7) {
    for (const pos of posList) for (const def of ranked[pos]) out.push({ partOfSpeech: pos, definition: def });
    return out;
  }
  for (const pos of posList) out.push({ partOfSpeech: pos, definition: ranked[pos][0] });
  for (const pos of posList) if (ranked[pos][1] && out.length < 7) out.push({ partOfSpeech: pos, definition: ranked[pos][1] });
  return out.slice(0, 7);
}
async function wiktLookup(word) {
  const r = await fetchWithTimeout("https://en.wiktionary.org/api/rest_v1/page/definition/" + encodeURIComponent(word), 6000);
  if (r.status === 404) throw new Error("notfound");
  if (!r.ok) throw new Error("bad");
  const data = await r.json();
  const entry = { word, phonetic: "", audio: "", meanings: [], examples: [], source: "Wiktionary" };
  const groups = (data && (data.en || data.English)) || [];
  const perPos = {};
  groups.forEach((m) => {
    const pos = (m.partOfSpeech || "").toLowerCase();
    (m.definitions || []).forEach((d) => {
      const text = stripHTML(d.definition);
      if (text) addSense(perPos, pos, text);
      (d.parsedExamples || []).forEach((pe) => { const e = stripHTML(pe.example); if (e) entry.examples.push(e); });
      (d.examples || []).forEach((ex) => { const e = stripHTML(ex); if (e) entry.examples.push(e); });
    });
  });
  entry.meanings = flattenSenses(perPos);
  if (!entry.meanings.length) throw new Error("notfound");
  entry.examples = uniq(entry.examples).slice(0, 8);
  return entry;
}
function stripWikitext(s) {
  s = String(s);
  s = s.replace(/\{\{(?:lb|lbl|label|term-label|tlb)\|en\|([^}]*)\}\}/gi, (m, g) => {
    const parts = g.split("|").filter((p) => p && !/^_|=/.test(p) &&
      !["and", "or", "also", "by extension", "chiefly", "usually", "often", "especially", "now", "sometimes"].includes(p));
    return parts.length ? "(" + parts.join(", ") + ") " : "";
  });
  s = s.replace(/\{\{(?:gloss|n-g|ngd|non-gloss definition|non gloss definition|q|qualifier)\|([^}]*)\}\}/gi, (m, g) => g.split("|")[0]);
  s = s.replace(/\{\{(?:ux|usex|uxi|coi)\|en\|((?:[^{}|]|\{\{[^{}]*\}\})*)(?:\|[^{}]*)?\}\}/gi, (m, g) => g);
  s = s.replace(/\{\{(?:alt form|alternative form of|alt sp|alternative spelling of|obs form|obsolete form of|standard spelling of|misspelling of|misspelling)\|en\|([^|}]+)[^}]*\}\}/gi, (m, w) => "alternative form of " + w);
  s = s.replace(/\{\{(?:inflection of|infl of)\|en\|([^|}]+)\|[^}]*\}\}/gi, (m, w) => "inflection of " + w);
  s = s.replace(/\{\{(present participle|gerund|past participle|simple past|plural|comparative|superlative) of\|en\|([^|}]+)[^}]*\}\}/gi, (m, k, w) => k + " of " + w);
  s = s.replace(/\{\{taxlink\|([^|}]+)[^}]*\}\}/gi, (m, g) => g);
  s = s.replace(/\{\{(?:l|m|mention|link|w|pedia)\|(?:en\|)?([^|}]+)(?:\|([^|}]+))?[^}]*\}\}/gi, (m, a, b) => b || a);
  s = s.replace(/\{\{[^{}]*\}\}/g, "").replace(/\{\{[^{}]*\}\}/g, "");
  s = s.replace(/\[\[([^\]|]+)\|([^\]]+)\]\]/g, "$2").replace(/\[\[([^\]]+)\]\]/g, "$1");
  s = s.replace(/\[(?:https?:)?\/\/\S+\s+([^\]]+)\]/gi, (m, text) => text);
  s = s.replace(/\[(?:https?:)?\/\/\S+\]/gi, "");
  s = s.replace(/'''?/g, "").replace(/<[^>]+>/g, "").replace(/&nbsp;/g, " ").replace(/&[a-z]+;/gi, " ");
  return s.replace(/\s+/g, " ").replace(/\(\s*\)/g, "").replace(/\(\s+/g, "(").replace(/\s+([.,;:)])/g, "$1").trim();
}
async function wiktParse(word) {
  const r = await fetchWithTimeout(
    "https://en.wiktionary.org/w/api.php?action=parse&prop=wikitext&formatversion=2&format=json&redirects=1&page=" + encodeURIComponent(word), 6000);
  if (!r.ok) throw new Error("bad");
  const j = await r.json();
  if (j && j.error && /missingtitle|nosuchpage/i.test(j.error.code || "")) throw new Error("notfound");
  const wt = j && j.parse && j.parse.wikitext;
  if (!wt) throw new Error("bad");
  const em = wt.match(/(?:^|\n)==\s*English\s*==\s*\n([\s\S]*?)(?:\n==[^=\n]|\n----\s*\n|$)/);
  if (!em) throw new Error("notfound");
  const POS_HEAD = /^={3,5}\s*(Noun|Verb|Adjective|Adverb|Interjection|Preposition|Conjunction|Pronoun|Numeral|Determiner|Phrase|Proverb|Prepositional phrase)\s*={3,5}\s*$/i;
  const OTHER_HEAD = /^={2,5}\s*(Etymology|Pronunciation|References|Anagrams|Derived|Related|Descendants|Translations|See also|Usage notes|Alternative forms|Further reading|Hyponyms|Hypernyms|Synonyms|Antonyms|Quotations|Coordinate|Holonyms|Meronyms|Conjugation|Declension|Inflection)/i;
  const entry = { word, phonetic: "", audio: "", meanings: [], examples: [], source: "Wiktionary" };
  const perPos = {};
  let cur = null;
  for (const raw of em[1].split("\n")) {
    const line = raw.replace(/\s+$/, "");
    const pm = line.match(POS_HEAD);
    if (pm) { cur = pm[1].toLowerCase().replace("prepositional phrase", "phrase"); continue; }
    if (OTHER_HEAD.test(line)) { cur = null; continue; }
    if (/^#:\s*\S/.test(line) && cur) {
      const ex = stripWikitext(line.replace(/^#:+\s*/, ""));
      const words = ex.split(" ").length;
      if (ex && !/[{}[\]|]/.test(ex) && /[a-z]/i.test(ex) && words >= 3 && words <= 30) entry.examples.push(ex);
      continue;
    }
    if (/^#[:*]/.test(line)) continue;
    if (!cur) continue;
    const dm = line.match(/^#{1,3}([^:*#].*)$/);
    if (!dm) continue;
    const def = stripWikitext(dm[1]);
    if (def && def.replace(/[^a-z]/gi, "").length > 1) addSense(perPos, cur, def);
  }
  entry.meanings = flattenSenses(perPos);
  if (!entry.meanings.length) throw new Error("notfound");
  entry.examples = uniq(entry.examples).slice(0, 8);
  return entry;
}
async function wiktEntry(word) {
  try { return await wiktParse(word); }
  catch (e) {
    if (e.message === "notfound") throw e;
    return await wiktLookup(word);
  }
}
const REDIRECT_RE = /^(?:a\s+)?(?:(?:common|commonly|obsolete|archaic|dated|rare|nonstandard|informal|alternative|alternate|superseded|proscribed|dialectal|pronunciation|eye[\s-]?dialectal?|mis[\s-]?spelled|mis[\s-]?spelt)\s+)*(?:mis[\s-]?spelling|spelling|form) of\s+(?:the\s+word\s+)?([a-z][a-z'’-]*(?:\s+[a-z][a-z'’-]*){0,3})/i;
function defHead(def) {
  return String(def || "").trim().replace(/^\((?:[^()]|\([^()]*\))*\)\s*/, "").split(/[(;,\u2014:]/)[0].trim();
}
function redirectTarget(entry) {
  const ms = (entry && entry.meanings) || [];
  if (!ms.length) return null;
  let hit = null;
  for (const m of ms) {
    const head = defHead(m.definition);
    const mm = REDIRECT_RE.exec(head);
    if (!mm || head.split(/\s+/).length > 6) return null;
    if (!hit) hit = mm[1].toLowerCase().replace(/’/g, "'").replace(/\s+/g, " ").trim();
  }
  return hit;
}
const INFLECTION_KW = /\b(participle|gerund|plural|simple past|past tense|present tense|preterite|comparative|superlative|third[- ]person|inflection|conjugation|infinitive|imperative|subjunctive|alternative form|obsolete form|singular of|nominative of|genitive of|dative of|accusative of|feminine of|masculine of|diminutive of)\b/i;
function senseLemma(def) {
  const head = defHead(def);
  if (!INFLECTION_KW.test(head)) return null;
  const ofs = [...head.matchAll(/\bof\s+(?:the\s+(?:word|verb|noun|adjective|form)\s+)?([a-z][a-z'’-]+)/gi)];
  return ofs.length ? ofs[ofs.length - 1][1].toLowerCase().replace(/’/g, "'") : null;
}
async function resolveForms(entry, _depth) {
  const ms = (entry && entry.meanings) || [];
  if (!ms.length) return entry;
  const tagged = ms.map((m) => ({ m, lemma: senseLemma(m.definition) }));
  const lemmas = [...new Set(tagged.filter((t) => t.lemma).map((t) => t.lemma))]
    .filter((l) => l !== entry.word && /^[a-z][a-z'’-]+$/.test(l)).slice(0, 2);
  if (!lemmas.length) return entry;
  const bases = {};
  await Promise.all(lemmas.map(async (l) => {
    const b = await lookupWord(l, (_depth || 0) + 1).catch(() => null);
    if (b && !b.error && b.meanings && b.meanings.length) bases[l] = b;
  }));
  if (!Object.keys(bases).length) return entry;
  const ownSenses = tagged.filter((t) => !t.lemma).map((t) => t.m);
  if (!ownSenses.length && lemmas.length === 1 && bases[lemmas[0]]) {
    const b = bases[lemmas[0]];
    b.inflectionOf = lemmas[0];
    b.word = entry.word;
    b.examples = uniq((entry.examples || []).concat(b.examples || [])).slice(0, 10);
    return b;
  }
  const hasOwn = ownSenses.length > 0;
  const out = [];
  let substituted = false;
  for (const t of tagged) {
    if (!t.lemma || !bases[t.lemma]) { out.push(t.m); continue; }
    const bm = bases[t.lemma].meanings;
    const samePos = bm.filter((x) => x.partOfSpeech === t.m.partOfSpeech);
    const use = samePos.length ? samePos : (hasOwn ? null : bm);
    if (!use) continue;
    use.slice(0, 2).forEach((lm) => {
      out.push({ partOfSpeech: lm.partOfSpeech, definition: t.lemma + ": " + lm.definition });
      substituted = true;
    });
  }
  if (!out.length) return entry;
  const seen = new Set();
  entry.meanings = out.filter((m) => { const k = (m.definition || "").toLowerCase(); return seen.has(k) ? false : seen.add(k); }).slice(0, 6);
  if (substituted) {
    entry.inflectionOf = lemmas[0];
    entry.examples = uniq((entry.examples || []).concat((bases[lemmas[0]].examples || []).slice(0, 3))).slice(0, 10);
  }
  return entry;
}
async function lookupWord(word, _depth) {
  let entry = await lookupRaw(word, _depth);
  if (!_depth && entry && !entry.error) {
    const target = redirectTarget(entry);
    if (target && target !== entry.word && /^[a-z][a-z'’ -]*$/.test(target) && target.split(" ").length <= 4) {
      const real = await lookupWord(target, (_depth || 0) + 1);
      if (real && !real.error) { real.correctedFrom = entry.word; return real; }
    }
    entry = await resolveForms(entry, _depth);
  }
  return entry;
}
async function sortByRarity(words) {
  const scored = await Promise.all(words.map(async (w) => {
    try {
      const r = await fetchWithTimeout("https://api.datamuse.com/words?max=1&md=f&sp=" + encodeURIComponent(w), 4000);
      const j = await r.json();
      const hit = (Array.isArray(j) ? j : [])[0];
      const ft = hit && hit.word === w && (hit.tags || []).find((t) => t.startsWith("f:"));
      return { w, f: ft ? parseFloat(ft.slice(2)) : 1e9 };
    } catch (e) { return { w, f: 1e9 }; }
  }));
  scored.sort((a, b) => a.f - b.f);
  return scored.map((s) => s.w);
}
async function lookupRaw(word, _depth) {
  word = String(word || "").toLowerCase().replace(/\s+/g, " ").trim();
  if (!word || /[^a-z'’ -]/.test(word) || !/[a-z]/.test(word)) return { error: "badword" };
  const parts = word.split(" ");
  if (parts.length > 4) return { error: "toolong" };
  const isPhrase = parts.length > 1;
  const cached = await one("SELECT data, at FROM word_cache WHERE word = ?", word);
  if (cached && Date.now() - Number(cached.at) < CACHE_TTL) {
    const entry = JSON.parse(cached.data);
    if (entry._v === CACHE_V) { entry.cached = true; return entry; }
  }
  const examplesP = _depth ? Promise.resolve([]) : tatoebaExamples(word);
  let entry = null, notfound = false, dictPhon = "", dictAudio = "";
  if (!isPhrase) {
    const [dRes, wRes] = await Promise.allSettled([
      dictLookup(word, _depth ? 1200 : 1800),
      wiktParse(word),
    ]);
    const d = dRes.status === "fulfilled" ? dRes.value : null;
    const w = wRes.status === "fulfilled" ? wRes.value : null;
    if (d) { dictPhon = d.phonetic; dictAudio = d.audio; }
    const msg = (res) => (res.status === "rejected" && res.reason && res.reason.message) || "";
    if (msg(dRes) === "notfound" && msg(wRes) === "notfound") notfound = true;
    if (d && w) {
      const dPos = new Set(d.meanings.map((m) => m.partOfSpeech)).size;
      entry = (dPos >= 2 && d.meanings.length >= w.meanings.length) ? d : w;
    } else {
      entry = d || w || null;
    }
  }
  if (!entry) {
    try { entry = await wiktEntry(word); }
    catch (e2) {
      if (e2.message === "notfound") notfound = true;
      await examplesP.catch(() => {});
      if (isPhrase && (notfound || e2.message === "bad")) {
        const hyphenated = await lookupWord(parts.join("-"), (_depth || 0) + 1).catch(() => null);
        if (hyphenated && !hyphenated.error) { hyphenated.correctedFrom = word; return hyphenated; }
        const more = await examplesP.catch(() => []);
        const content = parts.filter((p) => p.length > 1 && !STOPWORDS.has(p));
        const pool = (content.length ? content : parts).slice(0, 3);
        const aiP = aiDefinePhrase(word);
        const ordered = pool.length > 1 ? await sortByRarity(pool) : pool;
        let looked = await Promise.all(ordered.map((w) => lookupWord(w, (_depth || 0) + 1).catch(() => null)));
        const retryAt = looked.map((r, i) => (!r || r.error) ? i : -1).filter((i) => i >= 0);
        if (retryAt.length) {
          const retried = await Promise.all(retryAt.map((i) => lookupWord(ordered[i], (_depth || 0) + 1).catch(() => null)));
          retryAt.forEach((i, j) => { looked[i] = retried[j]; });
        }
        const aiMeanings = await aiP;
        if (aiMeanings) {
          const aiEntry = { word, phonetic: "", audio: "", meanings: aiMeanings, examples: uniq(more).slice(0, 8), source: "Gemini", aiDefined: true };
          aiEntry._v = CACHE_V;
          await run("INSERT INTO word_cache (word, data, at) VALUES (?, ?, ?) ON CONFLICT(word) DO UPDATE SET data=excluded.data, at=excluded.at",
            word, JSON.stringify(aiEntry), Date.now());
          return aiEntry;
        }
        const combined = { word, phonetic: "", audio: "", meanings: [], examples: [], source: "Wiktionary", combined: true, combinedFrom: [] };
        ordered.forEach((w, i) => {
          const r = looked[i];
          if (!r || r.error || !r.meanings || !r.meanings.length) return;
          combined.combinedFrom.push(w);
          r.meanings.slice(0, 2).forEach((m) => combined.meanings.push({ partOfSpeech: m.partOfSpeech, definition: w + ": " + m.definition }));
          combined.examples = combined.examples.concat((r.examples || []).slice(0, 2));
        });
        if (!combined.meanings.length) return { error: "notfound" };
        combined.meanings = combined.meanings.slice(0, 6);
        combined.examples = uniq(more.concat(combined.examples)).slice(0, 8);
        if (combined.combinedFrom.length === ordered.length) {
          combined._v = CACHE_V;
          await run("INSERT INTO word_cache (word, data, at) VALUES (?, ?, ?) ON CONFLICT(word) DO UPDATE SET data=excluded.data, at=excluded.at",
            word, JSON.stringify(combined), Date.now());
        }
        return combined;
      }
      if (notfound) return { error: "notfound" };
      if (cached) { const stale = JSON.parse(cached.data); stale.cached = true; stale.stale = true; return stale; }
      return { error: "unavailable" };
    }
  }
  if (!entry) { await examplesP.catch(() => {}); return { error: notfound ? "notfound" : "unavailable" }; }
  if (!entry.phonetic && dictPhon) entry.phonetic = dictPhon;
  if (!entry.audio && dictAudio) entry.audio = dictAudio;
  const more = (entry.examples && entry.examples.length >= 5) ? [] : await examplesP;
  if (more.length) { entry.examples = uniq(entry.examples.concat(more)).slice(0, 10); entry.tatoeba = true; }
  entry._v = CACHE_V;
  await run("INSERT INTO word_cache (word, data, at) VALUES (?, ?, ?) ON CONFLICT(word) DO UPDATE SET data=excluded.data, at=excluded.at",
    word, JSON.stringify(entry), Date.now());
  return entry;
}
function editDistance(a, b) {
  a = String(a); b = String(b);
  const m = a.length, n = b.length;
  if (!m) return n;
  if (!n) return m;
  let prev = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) {
    const cur = [i];
    for (let j = 1; j <= n; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[n];
}
async function datamuseSpell(qs) {
  try {
    const r = await fetchWithTimeout("https://api.datamuse.com/words?max=15&md=f&" + qs, 5000);
    if (!r.ok) return [];
    const j = await r.json();
    return (Array.isArray(j) ? j : []).map((x) => {
      const w = String(x.word || "").toLowerCase().trim();
      const ft = (x.tags || []).find((t) => t.startsWith("f:"));
      return { word: w, freq: ft ? parseFloat(ft.slice(2)) : 0 };
    }).filter((x) => x.word && /^[a-z][a-z'-]*$/.test(x.word));
  } catch (e) { return []; }
}
async function datamuseSug(word) {
  try {
    const r = await fetchWithTimeout("https://api.datamuse.com/sug?max=8&s=" + encodeURIComponent(word), 5000);
    if (!r.ok) return [];
    const j = await r.json();
    return (Array.isArray(j) ? j : []).map((x) => ({ word: String(x.word || "").toLowerCase().trim(), freq: 0 }))
      .filter((x) => x.word && /^[a-z][a-z'-]*$/.test(x.word));
  } catch (e) { return []; }
}
async function aiSuggestWord(word) {
  if (!AI_KEY) return null;
  try {
    const out = await callGemini({
      system:
        "You fix spelling. The user types one English word that is NOT in the dictionary - " +
        "almost certainly a typo. Reply with ONLY the single correctly-spelled word they " +
        "most likely meant: lowercase, no punctuation, no explanation. If nothing is plausible, reply exactly: none",
      user: word, maxTokens: 12
    });
    const w = String(out || "").toLowerCase().replace(/[^a-z'-]/g, "");
    return w && w !== "none" && w !== word ? w : null;
  } catch (e) { return null; }
}
async function aiDefinePhrase(phrase) {
  if (!AI_KEY) return null;
  try {
    const out = await callGemini({
      system:
        "You are a concise English dictionary. The user gives a multi-word English term with no " +
        "standard dictionary entry (a compound noun, fixed phrase, or idiom). Reply with ONLY a JSON " +
        "object of this exact shape, no prose around it:\n" +
        '{"partOfSpeech": "noun|verb|adjective|adverb|phrase", "definition": "one clear, concise sentence", ' +
        '"definition2": "a second common sense, or an empty string if there is only one"}\n' +
        "If the term isn't a real, meaningful English phrase, reply with definition set to an empty string.",
      user: "Define: " + phrase, maxTokens: 400, wantJSON: true
    });
    const def = String((out && out.definition) || "").trim();
    if (!def) return null;
    const pos = String((out && out.partOfSpeech) || "phrase").toLowerCase().replace(/[^a-z]/g, "").slice(0, 20) || "phrase";
    const meanings = [{ partOfSpeech: pos, definition: def.slice(0, 400) }];
    const def2 = String((out && out.definition2) || "").trim();
    if (def2) meanings.push({ partOfSpeech: pos, definition: def2.slice(0, 400) });
    return meanings;
  } catch (e) { return null; }
}
async function suggestWord(word) {
  word = String(word || "").toLowerCase().trim();
  if (word.length < 2 || /[^a-z'’-]/.test(word)) return null;
  const L = word.length;
  const maxEdit = Math.max(2, Math.round(L * 0.34));
  const cuts = [...new Set([1, Math.ceil(L * 0.3), Math.ceil(L * 0.5), Math.ceil(L * 0.7), L - 1]
    .filter((i) => i >= 1 && i <= L - 1))];
  const patternQs = [
    "sp=" + encodeURIComponent(word),
    "sp=" + encodeURIComponent(word + "*"),
    "sp=" + encodeURIComponent("*" + word)
  ];
  for (const i of cuts) {
    patternQs.push("sp=" + encodeURIComponent(word.slice(0, i) + "*" + word.slice(i)));
    patternQs.push("sp=" + encodeURIComponent(word.slice(0, i) + "*" + word.slice(i + 2)));
  }
  const results = await Promise.all([
    aiSuggestWord(word),
    datamuseSug(word),
    ...patternQs.map(datamuseSpell)
  ]);
  const aiPick = results[0];
  const freq = new Map();
  for (let r = 1; r < results.length; r++) {
    for (const { word: w, freq: f } of results[r]) freq.set(w, Math.max(freq.get(w) || 0, f));
  }

  if (aiPick && aiPick !== word && editDistance(aiPick, word) <= maxEdit + 1) return aiPick;

  const sortLetters = (s) => s.split("").sort().join("");
  const wKey = sortLetters(word);
  let best = null, bestScore = -Infinity;
  for (const [cand, f] of freq) {
    if (cand === word) continue;
    const d = editDistance(cand, word);
    if (d > maxEdit) continue;
    const anagram = cand.length === L && sortLetters(cand) === wKey;
    const score = Math.log10(f + 0.02) - 1.6 * d - 0.5 * Math.abs(cand.length - L)
      - (cand[0] === word[0] ? 0 : 1) + (anagram ? 4 : 0);
    if (score > bestScore) { bestScore = score; best = cand; }
  }
  return best;
}
async function synonyms(word) {
  async function datamuse(qs) {
    try {
      const r = await fetchWithTimeout("https://api.datamuse.com/words?max=14&" + qs + "=" + encodeURIComponent(word), 6000);
      if (!r.ok) return [];
      const j = await r.json();
      return (Array.isArray(j) ? j : []).map((x) => (x.word || "").trim())
        .filter((w) => w && w.toLowerCase() !== word && !/[^a-zA-Z' -]/.test(w)).slice(0, 12);
    } catch (e) { return []; }
  }
  const [syn, ant, ex] = await Promise.all([datamuse("rel_syn"), datamuse("rel_ant"), tatoebaExamples(word)]);
  return { synonyms: syn, antonyms: ant, examples: ex };
}
async function meansLike(word) {
  try {
    const r = await fetchWithTimeout("https://api.datamuse.com/words?max=14&ml=" + encodeURIComponent(word), 6000);
    if (!r.ok) return [];
    const j = await r.json();
    return (Array.isArray(j) ? j : []).map((x) => (x.word || "").trim())
      .filter((w) => w && w.toLowerCase() !== word && !/[^a-zA-Z' -]/.test(w)).slice(0, 12);
  } catch (e) { return []; }
}
const STOPWORDS = new Set(("the a an and or but of to in on at by for with from as is are was were be been being this that these those " +
  "his her its their your our my it he she they we you i not no than then so such very more most much many any all some " +
  "which who whom whose what when where why how if").split(" "));
async function collocations(word) {
  async function rel(kind) {
    try {
      const r = await fetchWithTimeout("https://api.datamuse.com/words?max=20&rel_" + kind + "=" + encodeURIComponent(word), 6000);
      if (!r.ok) return [];
      const j = await r.json();
      return (Array.isArray(j) ? j : []).map((x) => (x.word || "").trim())
        .filter((w) => w && w.toLowerCase() !== word.toLowerCase() && !/[^a-zA-Z' -]/.test(w) && !STOPWORDS.has(w.toLowerCase()))
        .slice(0, 10);
    } catch (e) { return []; }
  }
  const [before, after] = await Promise.all([rel("bgb"), rel("bga")]);
  return { before, after };
}

// Gemini API
const AI_KEY = process.env.GEMINI_API_KEY || "";
const AI_MODEL = process.env.GEMINI_MODEL || "gemini-flash-latest";
const AI_FALLBACK = "gemini-flash-lite-latest";
function aiEnabled() { return !!AI_KEY; }
function safeJSON(text) {
  try { return JSON.parse(text); } catch (e) {}
  const m = String(text).match(/\{[\s\S]*\}/);
  if (m) { try { return JSON.parse(m[0]); } catch (e) {} }
  return { _raw: String(text) };
}
async function callGemini({ system, user, messages, maxTokens = 4000, wantJSON = false }) {
  if (!AI_KEY) { const e = new Error("ai disabled"); e.code = "ai-disabled"; throw e; }
  const contents = messages
    ? messages.map((m) => ({ role: m.role === "assistant" ? "model" : "user", parts: [{ text: m.content }] }))
    : [{ role: "user", parts: [{ text: user }] }];
  const bodyObj = { contents, generationConfig: { maxOutputTokens: maxTokens } };
  if (system) bodyObj.systemInstruction = { parts: [{ text: system }] };
  if (wantJSON) bodyObj.generationConfig.responseMimeType = "application/json";
  const send = (model, ms) => fetchWithTimeout(
    "https://generativelanguage.googleapis.com/v1beta/models/" + encodeURIComponent(model) + ":generateContent",
    ms,
    { method: "POST", headers: { "content-type": "application/json", "x-goog-api-key": AI_KEY }, body: JSON.stringify(bodyObj) }
  );
  let r;
  try { r = await send(AI_MODEL, 25000); } catch (e) { r = null; }
  if ((!r || r.status === 429 || r.status >= 500) && AI_MODEL !== AI_FALLBACK) {
    try { r = await send(AI_FALLBACK, 30000); } catch (e) { r = null; }
  }
  if (!r) { const err = new Error("ai unreachable"); err.code = "ai-network"; throw err; }
  if (!r.ok) {
    const t = await r.text().catch(() => "");
    const err = new Error("ai http " + r.status);
    err.code = "ai-http"; err.status = r.status; err.detail = t.slice(0, 400);
    throw err;
  }
  const data = await r.json();
  const cand = (data.candidates || [])[0];
  const blocked = (data.promptFeedback && data.promptFeedback.blockReason) ||
    (cand && /SAFETY|PROHIBITED_CONTENT|RECITATION|BLOCKLIST/i.test(cand.finishReason || ""));
  if (!cand || blocked) { const e = new Error("ai declined"); e.code = "ai-refusal"; throw e; }
  const text = ((cand.content && cand.content.parts) || []).map((p) => p.text || "").join("\n").trim();
  return wantJSON ? safeJSON(text) : text;
}
function aiErrorResponse(res, e) {
  if (e.code === "ai-disabled") return sendJSON(res, 503, { error: "AI features are off. Set GEMINI_API_KEY in the server environment." });
  if (e.code === "ai-network") return sendJSON(res, 502, { error: "Couldn’t reach the Gemini API (it may have exceeded the function time limit)." });
  if (e.code === "ai-refusal") return sendJSON(res, 422, { error: "The model declined to answer that. Try rephrasing." });
  if (e.code === "ai-http") return sendJSON(res, 502, { error: "Gemini API error " + (e.status || "") + ((e.status === 400 || e.status === 401 || e.status === 403) ? " - check GEMINI_API_KEY." : e.status === 429 ? " - free-tier rate limit hit, try again shortly." : "") });
  return sendJSON(res, 500, { error: "AI request failed." });
}

// activity + state
function today() { return new Date().toISOString().slice(0, 10); }
async function bumpActivity(userId, patch) {
  const day = today();
  const row = await one("SELECT counts FROM activity WHERE user_id = ? AND day = ?", userId, day);
  const counts = row ? JSON.parse(row.counts) : {};
  for (const k in patch) counts[k] = (counts[k] || 0) + patch[k];
  await run("INSERT INTO activity (user_id, day, counts) VALUES (?, ?, ?) ON CONFLICT(user_id, day) DO UPDATE SET counts = excluded.counts",
    userId, day, JSON.stringify(counts));
}
async function loadState(userId) {
  const cards = (await many("SELECT data FROM cards WHERE user_id = ? ORDER BY created_at DESC", userId)).map((r) => JSON.parse(r.data));
  const history = (await many("SELECT data FROM history WHERE user_id = ? ORDER BY at DESC", userId)).map((r) => JSON.parse(r.data));
  const qrow = await one("SELECT data FROM quiz WHERE user_id = ?", userId);
  return { cards, history, quiz: qrow ? JSON.parse(qrow.data) : null };
}

// routes
const routes = [];
function route(method, pattern, handler) { routes.push({ method, pattern, handler }); }
function requireAuth(handler) {
  return async (ctx) => {
    if (!ctx.user) return sendJSON(ctx.res, 401, { error: "not signed in" });
    return handler(ctx);
  };
}

route("POST", "/api/register", async ({ res, body, ip }) => {
  if (rateLimited(ip)) return sendJSON(res, 429, { error: "too many attempts, wait a bit" });
  const email = String(body.email || "").trim().toLowerCase();
  const name = String(body.name || "").trim();
  const password = String(body.password || "");
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return sendJSON(res, 400, { error: "enter a valid email" });
  if (name.length < 1 || name.length > 40) return sendJSON(res, 400, { error: "name must be 1-40 characters" });
  if (password.length < 8) return sendJSON(res, 400, { error: "password must be at least 8 characters" });
  if (await one("SELECT 1 FROM users WHERE email = ?", email)) return sendJSON(res, 409, { error: "that email is already registered" });
  const info = await run("INSERT INTO users (email, name, pw, created_at) VALUES (?, ?, ?, ?)", email, name, hashPassword(password), Date.now());
  const id = info.lastInsertRowid;
  const token = await createSession(id);
  sendJSON(res, 201, { user: { id, email, name, createdAt: new Date().toISOString() } }, { "Set-Cookie": sessionCookie(token) });
});
route("POST", "/api/login", async ({ res, body, ip }) => {
  if (rateLimited(ip)) return sendJSON(res, 429, { error: "too many attempts, wait a bit" });
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  const row = await one("SELECT * FROM users WHERE email = ?", email);
  if (!row || !verifyPassword(password, row.pw)) return sendJSON(res, 401, { error: "wrong email or password" });
  const token = await createSession(Number(row.id));
  sendJSON(res, 200, { user: { id: Number(row.id), email: row.email, name: row.name, createdAt: new Date(Number(row.created_at)).toISOString() } }, { "Set-Cookie": sessionCookie(token) });
});
route("POST", "/api/logout", async ({ res, cookies }) => {
  if (cookies.sid) await run("DELETE FROM sessions WHERE token = ?", cookies.sid);
  sendJSON(res, 200, { ok: true }, { "Set-Cookie": clearCookie });
});
route("GET", "/api/me", async ({ res, user }) => {
  if (!user) return sendJSON(res, 401, { error: "not signed in" });
  sendJSON(res, 200, { user });
});

route("GET", "/api/state", requireAuth(async ({ res, user }) => {
  const st = await loadState(user.id);
  sendJSON(res, 200, { user, cards: st.cards, history: st.history, quiz: st.quiz });
}));

route("POST", "/api/cards", requireAuth(async ({ res, user, body }) => {
  const card = body && body.card;
  if (!card || !card.word) return sendJSON(res, 400, { error: "card.word required" });
  card.id = card.id || crypto.randomBytes(6).toString("hex");
  card.createdAt = card.createdAt || new Date().toISOString();
  const existing = await one("SELECT id FROM cards WHERE user_id = ? AND word = ?", user.id, card.word);
  if (existing) card.id = existing.id;
  await run("INSERT INTO cards (id, user_id, word, data, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET data = excluded.data, word = excluded.word",
    card.id, user.id, card.word, JSON.stringify(card), Date.parse(card.createdAt) || Date.now());
  sendJSON(res, 200, { card });
}));
route("DELETE", "/api/cards", requireAuth(async ({ res, user, query }) => {
  if (query.all === "1") { await run("DELETE FROM cards WHERE user_id = ?", user.id); return sendJSON(res, 200, { ok: true }); }
  if (query.ids) {
    const ids = String(query.ids).split(",").map((s) => s.trim()).filter(Boolean).slice(0, 500);
    if (!ids.length) return sendJSON(res, 400, { error: "ids required" });
    const placeholders = ids.map(() => "?").join(",");
    await run("DELETE FROM cards WHERE user_id = ? AND id IN (" + placeholders + ")", user.id, ...ids);
    return sendJSON(res, 200, { ok: true, deleted: ids.length });
  }
  if (query.id) { await run("DELETE FROM cards WHERE user_id = ? AND id = ?", user.id, query.id); return sendJSON(res, 200, { ok: true }); }
  sendJSON(res, 400, { error: "id, ids, or all=1 required" });
}));
route("POST", "/api/cards/refresh", requireAuth(async ({ res, user, body }) => {
  const BATCH = 10;
  const offset = Math.max(0, parseInt((body && body.cursor) || 0, 10) || 0);
  const total = Number((await one("SELECT COUNT(*) AS n FROM cards WHERE user_id = ?", user.id)).n) || 0;
  const rows = await many("SELECT id, word, data FROM cards WHERE user_id = ? ORDER BY created_at DESC, id LIMIT ? OFFSET ?", user.id, BATCH, offset);
  let updated = 0, failed = 0;
  await Promise.all(rows.map(async (row) => {
    let card;
    try { card = JSON.parse(row.data); } catch (e) { failed++; return; }
    let entry = null;
    try { entry = await lookupWord(card.word); } catch (e) { entry = null; }
    if (!entry || entry.error || !entry.meanings || !entry.meanings.length) { failed++; return; }
    const key = (ms) => JSON.stringify((ms || []).map((m) => [m.partOfSpeech, m.definition]));
    if (key(entry.meanings) === key(card.meanings) && (entry.examples || []).join("|") === (card.examples || []).join("|")) return;
    card.meanings = entry.meanings;
    card.examples = entry.examples || [];
    card.phonetic = entry.phonetic || card.phonetic || "";
    card.audio = entry.audio || card.audio || "";
    card.source = entry.source || card.source || "";
    if (entry.inflectionOf) card.inflectionOf = entry.inflectionOf; else delete card.inflectionOf;
    await run("UPDATE cards SET data = ? WHERE user_id = ? AND id = ?", JSON.stringify(card), user.id, row.id);
    updated++;
  }));
  const processed = offset + rows.length;
  sendJSON(res, 200, { total, processed, updated, failed, done: processed >= total || rows.length === 0 });
}));

route("POST", "/api/history", requireAuth(async ({ res, user, body }) => {
  const rec = body && body.rec;
  if (!rec || !rec.word) return sendJSON(res, 400, { error: "rec.word required" });
  rec.at = rec.at || new Date().toISOString();
  await run("INSERT INTO history (user_id, word, data, at) VALUES (?, ?, ?, ?) ON CONFLICT(user_id, word) DO UPDATE SET data = excluded.data, at = excluded.at",
    user.id, rec.word, JSON.stringify(rec), Date.parse(rec.at) || Date.now());
  await run("DELETE FROM history WHERE user_id = ? AND word NOT IN (SELECT word FROM history WHERE user_id = ? ORDER BY at DESC LIMIT 200)", user.id, user.id);
  sendJSON(res, 200, { ok: true });
}));
route("DELETE", "/api/history", requireAuth(async ({ res, user, query }) => {
  if (query.all === "1") { await run("DELETE FROM history WHERE user_id = ?", user.id); return sendJSON(res, 200, { ok: true }); }
  if (query.word) { await run("DELETE FROM history WHERE user_id = ? AND word = ?", user.id, query.word); return sendJSON(res, 200, { ok: true }); }
  sendJSON(res, 400, { error: "word or all=1 required" });
}));

route("PUT", "/api/quiz", requireAuth(async ({ res, user, body }) => {
  const q = body && body.quiz;
  if (!q || typeof q !== "object") return sendJSON(res, 400, { error: "quiz object required" });
  await run("INSERT INTO quiz (user_id, data) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET data = excluded.data", user.id, JSON.stringify(q));
  sendJSON(res, 200, { ok: true });
}));

route("PATCH", "/api/profile", requireAuth(async ({ res, user, body }) => {
  const name = String((body && body.name) || "").trim();
  if (name.length < 1 || name.length > 40) return sendJSON(res, 400, { error: "name must be 1-40 characters" });
  await run("UPDATE users SET name = ? WHERE id = ?", name, user.id);
  sendJSON(res, 200, { user: Object.assign({}, user, { name }) });
}));
route("POST", "/api/password", requireAuth(async ({ res, user, body, cookies }) => {
  const current = String((body && body.current) || "");
  const next = String((body && body.next) || "");
  if (next.length < 8) return sendJSON(res, 400, { error: "new password must be at least 8 characters" });
  const row = await one("SELECT pw FROM users WHERE id = ?", user.id);
  if (!row || !verifyPassword(current, row.pw)) return sendJSON(res, 401, { error: "current password is wrong" });
  await run("UPDATE users SET pw = ? WHERE id = ?", hashPassword(next), user.id);
  await run("DELETE FROM sessions WHERE user_id = ? AND token <> ?", user.id, cookies.sid || "");
  sendJSON(res, 200, { ok: true });
}));
route("POST", "/api/wipe", requireAuth(async ({ res, user }) => {
  await run("DELETE FROM cards WHERE user_id = ?", user.id);
  await run("DELETE FROM history WHERE user_id = ?", user.id);
  await run("DELETE FROM quiz WHERE user_id = ?", user.id);
  await run("DELETE FROM drafts WHERE user_id = ?", user.id);
  await run("DELETE FROM speak_sessions WHERE user_id = ?", user.id);
  await run("DELETE FROM activity WHERE user_id = ?", user.id);
  sendJSON(res, 200, { ok: true });
}));
route("POST", "/api/account/delete", requireAuth(async ({ res, user }) => {
  for (const tbl of ["cards", "history", "quiz", "drafts", "speak_sessions", "activity", "sessions"]) {
    await run("DELETE FROM " + tbl + " WHERE user_id = ?", user.id);
  }
  await run("DELETE FROM users WHERE id = ?", user.id);
  sendJSON(res, 200, { ok: true }, { "Set-Cookie": clearCookie });
}));

route("GET", "/api/lookup", requireAuth(async ({ res, query }) => {
  const entry = await lookupWord(query.word || "");
  const code = !entry.error ? 200
    : entry.error === "notfound" ? 404
    : entry.error === "badword" || entry.error === "toolong" ? 400
    : 502;
  sendJSON(res, code, entry);
}));
route("GET", "/api/suggest", requireAuth(async ({ res, query }) => {
  sendJSON(res, 200, { word: await suggestWord(String(query.word || "").toLowerCase().trim()) });
}));
route("GET", "/api/synonyms", requireAuth(async ({ res, query }) => {
  const w = String(query.word || "").toLowerCase().trim();
  if (!w || /[^a-z'’ -]/.test(w)) return sendJSON(res, 400, { error: "bad word" });
  let out = await synonyms(w);
  let head = w;
  if (!out.synonyms.length && !out.antonyms.length && !/\s/.test(w)) {
    const entry = await lookupWord(w).catch(() => null);
    let fix = null;
    if (entry && entry.correctedFrom) fix = entry.word;
    else if (entry && entry.error === "notfound") fix = await suggestWord(w);
    if (fix && fix !== w) {
      const better = await synonyms(fix);
      if (better.synonyms.length || better.antonyms.length) {
        out = better; out.correctedFrom = w; out.word = fix; head = fix;
      } else {
        const rel = await meansLike(fix);
        if (rel.length) { out = { synonyms: rel, antonyms: [], examples: better.examples, correctedFrom: w, word: fix, approx: true }; head = fix; }
      }
    }
    if (!out.synonyms.length && !out.antonyms.length) {
      const related = await meansLike(head);
      if (related.length) { out.synonyms = related; out.approx = true; }
    }
  }
  sendJSON(res, 200, out);
}));
route("GET", "/api/collocations", requireAuth(async ({ res, query }) => {
  const w = String(query.word || "").toLowerCase().trim();
  if (!w || /[^a-z'’ -]/.test(w)) return sendJSON(res, 400, { error: "bad word" });
  sendJSON(res, 200, await collocations(w));
}));

route("POST", "/api/activity", requireAuth(async ({ res, user, body }) => {
  const patch = (body && body.patch) || {};
  const clean = {};
  for (const k in patch) { const n = Number(patch[k]); if (Number.isFinite(n) && n > 0 && n < 100000 && /^[a-z_]{1,24}$/.test(k)) clean[k] = n; }
  if (Object.keys(clean).length) await bumpActivity(user.id, clean);
  sendJSON(res, 200, { ok: true });
}));
route("GET", "/api/activity", requireAuth(async ({ res, user }) => {
  const rows = await many("SELECT day, counts FROM activity WHERE user_id = ? ORDER BY day DESC LIMIT 180", user.id);
  sendJSON(res, 200, { days: rows.map((r) => ({ day: r.day, counts: JSON.parse(r.counts) })) });
}));

route("GET", "/api/drafts", requireAuth(async ({ res, user }) => {
  const rows = await many("SELECT id, prompt, text, feedback, created_at, updated_at FROM drafts WHERE user_id = ? ORDER BY updated_at DESC LIMIT 100", user.id);
  sendJSON(res, 200, { drafts: rows.map((r) => ({ id: r.id, prompt: r.prompt, text: r.text, feedback: r.feedback, createdAt: new Date(Number(r.created_at)).toISOString(), updatedAt: new Date(Number(r.updated_at)).toISOString() })) });
}));
route("POST", "/api/drafts", requireAuth(async ({ res, user, body }) => {
  const d = (body && body.draft) || {};
  const id = d.id || crypto.randomBytes(6).toString("hex");
  const now = Date.now();
  const exists = await one("SELECT created_at FROM drafts WHERE id = ? AND user_id = ?", id, user.id);
  await run("INSERT INTO drafts (id, user_id, prompt, text, feedback, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET prompt=excluded.prompt, text=excluded.text, feedback=excluded.feedback, updated_at=excluded.updated_at",
    id, user.id, String(d.prompt || ""), String(d.text || ""), d.feedback == null ? null : String(d.feedback), exists ? Number(exists.created_at) : now, now);
  sendJSON(res, 200, { id });
}));
route("DELETE", "/api/drafts", requireAuth(async ({ res, user, query }) => {
  if (query.id) await run("DELETE FROM drafts WHERE user_id = ? AND id = ?", user.id, query.id);
  sendJSON(res, 200, { ok: true });
}));

route("GET", "/api/speak-sessions", requireAuth(async ({ res, user }) => {
  const rows = await many("SELECT id, mode, prompt, transcript, analysis, score, at FROM speak_sessions WHERE user_id = ? ORDER BY at DESC LIMIT 60", user.id);
  sendJSON(res, 200, { sessions: rows.map((r) => ({ id: r.id, mode: r.mode, prompt: r.prompt, transcript: r.transcript, analysis: r.analysis ? JSON.parse(r.analysis) : null, score: r.score == null ? null : Number(r.score), at: new Date(Number(r.at)).toISOString() })) });
}));

route("GET", "/api/ai/status", requireAuth(async ({ res }) => {
  sendJSON(res, 200, { enabled: aiEnabled(), model: aiEnabled() ? AI_MODEL : null });
}));

route("POST", "/api/ai/fluency", requireAuth(async ({ res, user, body }) => {
  const transcript = String((body && body.transcript) || "").trim().slice(0, 4000);
  const prompt = String((body && body.prompt) || "").trim().slice(0, 500);
  const mode = String((body && body.mode) || "freestyle").slice(0, 20);
  if (transcript.split(/\s+/).length < 5) return sendJSON(res, 400, { error: "Need a longer transcript (speak for ~30 seconds)." });
  const prev = (await many("SELECT score FROM speak_sessions WHERE user_id = ? AND score IS NOT NULL ORDER BY at DESC LIMIT 5", user.id)).map((p) => Number(p.score)).reverse();
  const hist = prev.length ? "The learner's recent fluency scores (oldest to newest): " + prev.join(", ") + "." : "This is the learner's first tracked session.";
  const system = [
    "You are an expert English fluency coach analysing a ~30-second spoken answer that was auto-transcribed (so ignore capitalisation/punctuation artefacts; judge the spoken language itself).",
    "Be specific, kind and direct. Quote the learner's own words when pointing at problems.",
    "Reply with ONLY a JSON object, no prose around it, matching exactly this shape:",
    `{
  "grammar_errors": [ { "quote": "", "issue": "", "fix": "" } ],
  "clarity_issues": [ "" ],
  "tone_rhythm": [ "" ],
  "filler_words": { "list": [ { "word": "", "count": 0 } ], "note": "" },
  "confidence": { "level": "low|medium|high", "evidence": "" },
  "native_vs_nonnative": [ { "habit": "", "why_it_sounds_nonnative": "", "native_alternative": "" } ],
  "natural_rewrite": "the learner's full answer rewritten in natural, confident spoken English",
  "speaking_drill": "a specific 1-minute drill targeting this learner's weakest area, with exact sentences to practise",
  "fluency_score": 0,
  "progress_note": "one sentence comparing to their recent scores"
}`,
    "fluency_score is 1-100 (CEFR: ~40=B1, ~60=B2, ~75=C1, ~88=C2). " + hist
  ].join("\n");
  const u = (prompt ? "Speaking prompt: \"" + prompt + "\"\n\n" : "") + "Transcript of what the learner said:\n\"" + transcript + "\"";
  let out;
  try { out = await callGemini({ system, user: u, maxTokens: 8000, wantJSON: true }); }
  catch (e) { return aiErrorResponse(res, e); }
  const score = Number(out.fluency_score);
  await run("INSERT INTO speak_sessions (id, user_id, mode, prompt, transcript, analysis, score, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    crypto.randomBytes(6).toString("hex"), user.id, mode, prompt, transcript, JSON.stringify(out),
    Number.isFinite(score) ? Math.round(score) : null, Date.now());
  await bumpActivity(user.id, { speaking_sessions: 1 });
  sendJSON(res, 200, { analysis: out, history: prev.concat(Number.isFinite(score) ? [Math.round(score)] : []) });
}));

route("POST", "/api/ai/writing", requireAuth(async ({ res, user, body }) => {
  const text = String((body && body.text) || "").trim().slice(0, 8000);
  const prompt = String((body && body.prompt) || "").trim().slice(0, 800);
  if (text.split(/\s+/).length < 20) return sendJSON(res, 400, { error: "Write at least ~20 words first." });
  const system = [
    "You are a C2-level English writing examiner. Assess the learner's text against CEFR descriptors for range, accuracy, coherence/cohesion, and register.",
    "Reply with ONLY a JSON object of this exact shape:",
    `{
  "level": "A2|B1|B2|C1|C2",
  "score": 0,
  "strengths": [ "" ],
  "priorities": [ "" ],
  "line_edits": [ { "original": "", "improved": "", "why": "" } ],
  "upgraded_version": "the learner's text rewritten at a strong C2 level, same meaning and length",
  "one_thing_to_practise": ""
}`,
    "score is 1-100. Give 3-6 line_edits quoting the learner's actual sentences."
  ].join("\n");
  const u = (prompt ? "Task the learner was answering: \"" + prompt + "\"\n\n" : "") + "Learner's text:\n" + text;
  let out;
  try { out = await callGemini({ system, user: u, maxTokens: 8000, wantJSON: true }); }
  catch (e) { return aiErrorResponse(res, e); }
  await bumpActivity(user.id, { writing_feedback: 1 });
  sendJSON(res, 200, out);
}));

route("POST", "/api/ai/nuance", requireAuth(async ({ res, body }) => {
  const words = (Array.isArray(body && body.words) ? body.words : []).map((w) => String(w).trim().toLowerCase())
    .filter((w) => w && !/[^a-z' -]/.test(w)).slice(0, 6);
  if (words.length < 2) return sendJSON(res, 400, { error: "Give at least two words to compare." });
  const system = "You are an English usage expert. Explain the nuance between these near-synonyms for a C1/C2 learner: connotation, register (formal/neutral/informal), typical collocations, and a short example sentence for each that shows where it fits and the others wouldn't. Be concise. Plain text, use the word as a small heading.";
  let out;
  try { out = await callGemini({ system, user: "Compare: " + words.join(", "), maxTokens: 2500 }); }
  catch (e) { return aiErrorResponse(res, e); }
  sendJSON(res, 200, { explanation: out });
}));

route("POST", "/api/ai/sentence", requireAuth(async ({ res, user, body }) => {
  const word = String((body && body.word) || "").trim().toLowerCase().slice(0, 40);
  const sentence = String((body && body.sentence) || "").trim().slice(0, 400);
  if (!word || sentence.split(/\s+/).length < 4) return sendJSON(res, 400, { error: "Write a full sentence using the word." });
  const system = "You check whether a learner used a target word correctly and naturally in their own sentence. Reply with ONLY JSON: {\"ok\": true|false, \"note\": \"one or two sentences of feedback\", \"better\": \"a more natural version, or empty string if theirs is already good\"}.";
  let out;
  try { out = await callGemini({ system, user: "Target word: " + word + "\nLearner's sentence: " + sentence, maxTokens: 1000, wantJSON: true }); }
  catch (e) { return aiErrorResponse(res, e); }
  await bumpActivity(user.id, { sentences_written: 1 });
  sendJSON(res, 200, out);
}));

route("POST", "/api/ai/impromptu", requireAuth(async ({ res, body }) => {
  const level = String((body && body.level) || "C1").slice(0, 4);
  const system = "Generate ONE short impromptu-speaking prompt for an advanced English learner to answer aloud in 60 seconds. It should invite opinion, comparison or a personal story - not a yes/no. Reply with ONLY the prompt text, one sentence, no preamble.";
  let out;
  try { out = await callGemini({ system, user: "Level: " + level + ". Give me a fresh prompt.", maxTokens: 150 }); }
  catch (e) { return aiErrorResponse(res, e); }
  sendJSON(res, 200, { prompt: out.replace(/^["']|["']$/g, "").trim() });
}));

route("POST", "/api/ai/chat", requireAuth(async ({ res, body }) => {
  const msgs = (Array.isArray(body && body.messages) ? body.messages : [])
    .filter((m) => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string")
    .slice(-16).map((m) => ({ role: m.role, content: m.content.slice(0, 3000) }));
  if (!msgs.length || msgs[msgs.length - 1].role !== "user") return sendJSON(res, 400, { error: "Send a conversation ending with a user message." });
  const scenario = String((body && body.scenario) || "").slice(0, 300);
  const system = "You are an English conversation partner for an advanced learner doing a spoken-style roleplay" +
    (scenario ? (": " + scenario) : "") +
    ". Stay in character, keep replies to 2-4 sentences, natural and idiomatic. After your reply, on a new line starting with 'TIP:', give one short note on the learner's last message (a phrasing upgrade, a small correction, or praise).";
  let text;
  try { text = await callGemini({ system, messages: msgs, maxTokens: 1000 }); }
  catch (e) { return aiErrorResponse(res, e); }
  sendJSON(res, 200, { reply: text });
}));

// the handler
module.exports = async function handler(req, res) {
  let pathname, search;
  try {
    const u = new URL(req.url, "http://x");
    pathname = u.pathname; search = u.searchParams;
  } catch (e) { return send(res, 400, "bad url", { "Content-Type": "text/plain" }); }

  // On Vercel every /api/* request is rewritten to /api?__p=<rest> (see vercel.json)
  const rewritten = search.get("__p");
  if (rewritten != null) { search.delete("__p"); if (!pathname.startsWith("/api/") || pathname === "/api/index") pathname = "/api/" + rewritten; }

  if (!pathname.startsWith("/api/")) return serveStatic(req, res, req.url);

  try {
    await ready();
  } catch (e) {
    console.error("DB init failed:", e);
    return sendJSON(res, 500, { error: "database unavailable" });
  }
  if (Math.random() < 0.02) run("DELETE FROM sessions WHERE expires_at < ?", Date.now()).catch(() => {});

  const cookies = parseCookies(req);
  let user = null;
  try { user = await userForToken(cookies.sid); } catch (e) {}
  const ip = (req.headers["x-forwarded-for"] || (req.socket && req.socket.remoteAddress) || "?").split(",")[0].trim();

  const match = routes.find((r) => r.method === req.method && r.pattern === pathname);
  if (!match) return sendJSON(res, 404, { error: "unknown endpoint" });

  let body = {};
  if (req.method === "POST" || req.method === "PUT" || req.method === "PATCH") {
    if (req.body && typeof req.body === "object" && !Buffer.isBuffer(req.body)) body = req.body;
    else if (typeof req.body === "string" && req.body) { try { body = JSON.parse(req.body); } catch (e) { body = {}; } }
    else body = await readBody(req);
  }
  const query = {};
  if (search) search.forEach((v, k) => { query[k] = v; });

  try {
    await match.handler({ req, res, body, query, cookies, user, ip });
  } catch (e) {
    console.error(req.method, pathname, e);
    if (!res.headersSent) sendJSON(res, 500, { error: "server error" });
  }
};
