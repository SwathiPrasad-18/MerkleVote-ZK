'use strict';
// MerkleVote-RF pilot coordinator. One process hosts the registrar desk, checkpoint committee, POL, revocation
// authorities (RA) and trustees. Each role loads its own key file from SECRETS_DIR, so roles can later move to
// separate machines. The ballot log itself lives on the CometBFT validators: every log entry is a transaction.
//
// PILOT TRUST NOTE: while all roles run here, whoever controls this machine controls the election. See deploy/README.md.
//
// Env: DATA_DIR (/data/coordinator)  SECRETS_DIR (/secrets)  SHARED_DIR (/shared)  CHAIN_RPC (comma list of http://nodeX:26657)
//      PORT (8443)  HOST (0.0.0.0)  TLS_CERT/TLS_KEY (optional: HTTPS)
const http = require('http'); const https = require('https'); const fs = require('fs'); const path = require('path'); const crypto = require('crypto');
const ROOT = path.join(__dirname, '..');
const { Election } = require('../src/election'); const SM = require('../src/statemachine'); const g = require('../src/crypto/group');
const ZR = require('../src/rf/zkrf'); const X = require('../src/rf/escrow'); const { auditBallotLog, combineTally } = require('../src/trustee');
const { Chain, chainEntries } = require('./chain');

const env = (k, d) => (process.env[k] === undefined || process.env[k] === '' ? d : process.env[k]);
const DATA = env('DATA_DIR', '/data/coordinator'), SECRETS = env('SECRETS_DIR', '/secrets'), SHARED = env('SHARED_DIR', '/shared');
const WEB = path.join(__dirname, 'web'); const KEYS = path.join(ROOT, 'build', 'rf');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.wasm': 'application/wasm', '.zkey': 'application/octet-stream', '.svg': 'image/svg+xml' };
const readJ = (f) => JSON.parse(fs.readFileSync(f, 'utf8'));
const fail = (status, message, extra = {}) => Object.assign(new Error(message), { status, ...extra });

class Coordinator {
  static async create() {
    const c = new Coordinator(); fs.mkdirSync(DATA, { recursive: true });
    const params = readJ(path.join(SHARED, 'election-params.json'));
    const sec = (n) => readJ(path.join(SECRETS, n));
    const secrets = { electionId: params.electionId, dkg: sec('trustees.json').dkg, committee: sec('committee.json').committee, replicaKeys: null, ra: sec('ra.json').ra, polKey: sec('pol.json').polKey };
    c.election = await Election.create({ ...params.create, mode: 'escrow', secrets });
    const pub = readJ(path.join(SHARED, 'public-election.json'));
    if (pub.config.P !== c.election.cfg.P) throw new Error('secrets do not match the published election manifest (P differs)');
    c.trust = readJ(path.join(SHARED, 'trust.json'));                       // pinned chain_id + genesis validators
    c.admin = sec('admin.json');                                            // { salt, hash } scrypt
    c.chain = new Chain(env('CHAIN_RPC', 'http://node0:26657,http://node1:26657,http://node2:26657,http://node3:26657').split(','));
    c.eventsFile = path.join(DATA, 'events.jsonl'); c.requestsFile = path.join(DATA, 'requests.json');
    c.requests = fs.existsSync(c.requestsFile) ? readJ(c.requestsFile) : {};
    c.rateLimit = Number(env('RATE_LIMIT', 120));   // API requests per IP per 10 s
    c.phase = 'registration'; c.tally = null; c.audit = null; c.sessions = new Map(); c.hits = new Map(); c.queue = Promise.resolve(); c.ballots = 0;
    const events = fs.existsSync(c.eventsFile) ? fs.readFileSync(c.eventsFile, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [];
    for (const ev of events) await c.replay(ev);
    c.events = events; return c;
  }
  // ---------------------------------------------------------------- event log (local state; the chain is the source of truth for the ballot log)
  persist(ev) { fs.appendFileSync(this.eventsFile, JSON.stringify(ev) + '\n'); this.events.push(ev); }
  saveRequests() { fs.writeFileSync(this.requestsFile + '.tmp', JSON.stringify(this.requests)); fs.renameSync(this.requestsFile + '.tmp', this.requestsFile); }
  async replay(ev) {
    const e = this.election;
    if (ev.t === 'register') e.registry.register(ev.reg);
    else if (ev.t === 'advance') { const { checkpoint } = e.registry.advanceEpoch(); if (checkpoint.K !== ev.entry.ckpt.K) throw new Error('replay: checkpoint mismatch at epoch ' + checkpoint.epoch); this.phase = 'voting'; }
    else if (ev.t === 'revoke') { e.ra.crl.push(ev.entry.req); e.ra.decrypted.add(ev.entry.index); }
    else if (ev.t === 'close') this.phase = 'closed';
    else if (ev.t === 'tally') { this.tally = ev.tally; this.phase = 'tallied'; }
  }
  serial(fn) { const p = this.queue.then(fn, fn); this.queue = p.catch(() => {}); return p; }
  // Submit a coordinator entry. The event is persisted BEFORE submission; resync() resubmits anything the chain lacks.
  async submitLogged(ev) {
    this.persist({ ...ev, submitted: false });
    const r = await this.chain.submit(ev.entry);
    if (!r.ok) throw fail(502, `validators rejected the ${ev.entry.type} entry: ${r.reason}`, { reason: r.reason });
    return r;
  }
  // Compare local coordinator entries with the authenticated chain log and resubmit missing ones (after a crash).
  async resync() {
    const ce = await chainEntries(this.trust, this.chain.fetcher()); if (!ce.ok) return { ok: false, reason: ce.reason };
    const onChain = new Set(ce.entries.map((x) => g.canon(x)));
    const mine = this.events.filter((x) => x.entry); const missing = mine.filter((x) => !onChain.has(g.canon(x.entry)));
    const out = [];
    for (const m of missing) { const r = await this.chain.submit(m.entry); out.push({ type: m.entry.type, ok: r.ok, reason: r.reason }); if (!r.ok) break; }
    this.ballots = ce.entries.filter((x) => x && x.type === 'ballot').length;
    return { ok: true, chainEntries: ce.entries.length, resubmitted: out };
  }
  // ---------------------------------------------------------------- public data
  status() {
    const e = this.election; const cp = e.registry.latest();
    return { name: e.cfg.name, phase: this.phase, candidates: e.cfg.candidates, depth: e.cfg.depth, epoch: cp ? cp.epoch : 0, registered: e.registry.leaves.length,
      pendingActivation: e.registry.pending.length, pendingRequests: Object.values(this.requests).filter((r) => r.state === 'pending').length,
      revocations: e.ra.crl.length, ballots: this.ballots, trustees: { n: e.cfg.n, t: e.cfg.t }, ra: { m: e.cfg.ra.m, t: e.cfg.ra.t },
      validators: this.trust.validators.length, trustFingerprint: this.trustFingerprint(), manifest: e.cfg.P, pilotNotice: 'All authorities run on one machine in this pilot.' };
  }
  trustFingerprint() { return g.sha256Hex(g.canon(this.trust)).slice(0, 16); }
  publicView() { const e = this.election; return { config: e.cfg, checkpoint: e.registry.latest(), checkpoints: e.registry.checkpoints, leaves: e.registry.publicLeaves(), phase: this.phase }; }
  // ---------------------------------------------------------------- audit + tally (chain-anchored)
  async publicAudit() {
    const e = this.election; const ce = await chainEntries(this.trust, this.chain.fetcher()); if (!ce.ok) return { ok: false, reason: 'chain_' + ce.reason };
    const a = await auditBallotLog({ cfg: e.cfg, vk: e.vk, regVk: e.regVk, entries: ce.entries, issuance: e.registry.publicIssuance(), anchor: { rootHex: ce.rootHex } });
    if (!a.ok) return a;
    const res = { ok: true, accepted: a.accepted, entries: ce.entries.length, rootHex: ce.rootHex, anchorHeight: ce.anchorHeight, signers: ce.signers };
    if (this.tally) {
      if (JSON.stringify(a.aggregate) !== JSON.stringify(this.tally.aggregate)) return { ok: false, reason: 'aggregate_mismatch' };
      const t = combineTally({ cfg: e.cfg, aggregate: a.aggregate, partials: this.tally.partials, rootHex: ce.rootHex });
      if (!t.ok) return t; if (JSON.stringify(t.counts) !== JSON.stringify(this.tally.counts)) return { ok: false, reason: 'counts_mismatch' };
      res.counts = t.counts;
    }
    return res;
  }
  async finalize() {
    // The close entry's result is signed in the NEXT block's header, so wait (briefly) until that header exists.
    const e = this.election; let ce = null;
    for (let k = 0; k < 30; k++) { ce = await chainEntries(this.trust, this.chain.fetcher()); const last = ce.ok && ce.entries[ce.entries.length - 1]; if (last && last.type === 'close') break; await new Promise((r) => setTimeout(r, 2000)); }
    if (!ce.ok) throw fail(502, 'chain audit failed: ' + ce.reason);
    const last = ce.entries[ce.entries.length - 1]; if (!last || last.type !== 'close') throw fail(409, 'the close entry is not yet committed on the chain');
    const issuance = e.registry.publicIssuance(); const partials = []; let why = null;
    for (const t of e.trustees) { const r = await t.decryptShare({ entries: ce.entries, checkpoints: e.registry.checkpoints, issuance, anchor: { rootHex: ce.rootHex } }); if (r.ok) partials.push(r); else why = why || r.reason; }
    if (partials.length < e.cfg.t) throw fail(422, 'trustees refused to decrypt: ' + why);
    const res = combineTally({ cfg: e.cfg, aggregate: partials[0].aggregate, partials, rootHex: ce.rootHex }); if (!res.ok) throw fail(422, res.reason);
    return { counts: res.counts, aggregate: partials[0].aggregate, partials: partials.map((p) => ({ index: p.index, parts: p.parts })), rootHex: ce.rootHex, anchorHeight: ce.anchorHeight, accepted: partials[0].accepted, at: new Date().toISOString() };
  }
  // ---------------------------------------------------------------- admin auth (scrypt password, short-lived bearer sessions)
  login(password) {
    const h = crypto.scryptSync(String(password || ''), Buffer.from(this.admin.salt, 'hex'), 32);
    if (!crypto.timingSafeEqual(h, Buffer.from(this.admin.hash, 'hex'))) throw fail(401, 'wrong password');
    const tok = crypto.randomBytes(24).toString('hex'); this.sessions.set(tok, Date.now() + 8 * 3600e3); return { token: tok, expiresInHours: 8 };
  }
  requireAdmin(req) { const t = (req.headers.authorization || '').replace(/^Bearer /, ''); const exp = this.sessions.get(t); if (!exp || exp < Date.now()) { this.sessions.delete(t); throw fail(401, 'admin login required'); } }
  // ---------------------------------------------------------------- routes
  async route(req, url, body) {
    const e = this.election; const m = req.method, p = url.pathname;
    if (m === 'GET' && p === '/api/status') return this.status();
    if (m === 'GET' && p === '/api/public') return this.publicView();
    if (m === 'GET' && p === '/api/trust') return { ...this.trust, fingerprint: this.trustFingerprint() };
    if (m === 'GET' && p === '/api/issuance') return e.registry.publicIssuance();
    if (m === 'GET' && p === '/api/export') return { config: e.cfg, vk: e.vk, regVk: e.regVk, trust: this.trust, issuance: e.registry.publicIssuance(), tally: this.tally };
    if (m === 'GET' && p === '/api/tally') return this.tally ? { ready: true, candidates: e.cfg.candidates, counts: this.tally.counts, accepted: this.tally.accepted, rootHex: this.tally.rootHex, at: this.tally.at } : { ready: false };
    if (m === 'GET' && p === '/api/audit') return this.serial(() => this.publicAudit());
    if (m === 'POST' && p.startsWith('/api/chain/')) {                      // read-only proxy for in-browser light clients
      const method = p.slice('/api/chain/'.length); if (!['status', 'genesis', 'commit', 'block', 'block_results'].includes(method)) throw fail(404, 'not allowed');
      const params = {}; if (body && body.height !== undefined) { if (!/^\d{1,12}$/.test(String(body.height))) throw fail(400, 'bad height'); params.height = String(body.height); }
      return this.chain.call(method, params, 15000);
    }
    if (m === 'POST' && p === '/api/enroll/request') {                      // voter device: commitment + escrow + REG proof
      if (!['registration', 'voting'].includes(this.phase)) throw fail(409, 'enrolment is closed');
      const { commitment, escrow, proof } = body || {}; if (!commitment || !escrow || !proof) throw fail(400, 'commitment, escrow and proof are required');
      if (!X.checkEscrowPublic(escrow)) throw fail(422, 'invalid escrow');
      const pubs = X.regPublicSignals({ E: e.cfg.electionId, c: commitment, U: escrow.U, ct: escrow.ct, PK: e.cfg.ra.PK });
      if (!(await ZR.verify(e.regVk, pubs, proof))) throw fail(422, 'registration proof does not verify');
      const id = crypto.randomBytes(9).toString('base64url'); const code = g.sha256Hex(String(commitment)).slice(0, 6).toUpperCase();
      if (Object.values(this.requests).some((r) => r.commitment === String(commitment))) throw fail(409, 'this credential was already submitted');
      if (Object.keys(this.requests).length > 20000) throw fail(503, 'too many pending requests');
      this.requests[id] = { id, code, commitment: String(commitment), escrow, proof, state: 'pending', at: Date.now() }; this.saveRequests();
      return { id, code };
    }
    if (m === 'GET' && p.startsWith('/api/enroll/status/')) { const r = this.requests[p.split('/').pop()]; if (!r) throw fail(404, 'unknown request'); return { state: r.state, index: r.index, code: r.code, reason: r.reason }; }
    // Ballots are NOT serialised here: ordering is the validators' job (CometBFT mempool + consensus).
    if (m === 'POST' && p === '/api/vote') {
      if (this.phase !== 'voting') throw fail(409, 'voting is not open');
      const msg = (body && body.msg) || body; let entry; try { entry = SM.ballotEntry(msg); } catch (x) { throw fail(400, 'malformed ballot'); }
      if (this.inflight >= 200) throw fail(503, 'busy, retry in a few seconds');
      this.inflight = (this.inflight || 0) + 1; let r; try { r = await this.chain.submit(entry); } finally { this.inflight--; }
      if (r.ok) this.ballots++;
      return { ok: r.ok, reason: r.reason, height: r.height, txB64: r.txB64, stage: r.stage };
    }
    // ---- admin
    if (m === 'POST' && p === '/api/admin/login') return this.login(body && body.password);
    if (p.startsWith('/api/admin/')) this.requireAdmin(req);
    if (m === 'GET' && p === '/api/admin/requests') return Object.values(this.requests).filter((r) => r.state === 'pending').map((r) => ({ id: r.id, code: r.code, at: r.at }));
    if (m === 'POST' && p === '/api/admin/approve') return this.serial(async () => {
      const r = this.requests[body && body.id]; if (!r || r.state !== 'pending') throw fail(404, 'no such pending request');
      const regNo = String((body && body.regNo) || '').trim(); if (!/^[A-Za-z0-9._\-/]{1,64}$/.test(regNo)) throw fail(400, 'enter the voter\'s registration number (letters, digits, . _ - /)');
      if (String(body.code || '').toUpperCase() !== r.code) throw fail(400, 'the code shown on the voter\'s screen does not match this request');
      const reg = { regNo, bioTag: 'regno:' + g.sha256Hex(regNo.toLowerCase()), commitment: r.commitment, escrow: r.escrow, proof: r.proof };
      let res; try { res = await e.registerEscrow(reg); } catch (x) { throw fail(409, x.message); }
      this.persist({ t: 'register', reg }); r.state = 'approved'; r.index = res.index; delete r.proof; this.saveRequests();
      return { ok: true, index: res.index, note: 'the voter can vote after you publish the next checkpoint' };
    });
    if (m === 'POST' && p === '/api/admin/reject') { const r = this.requests[body && body.id]; if (!r || r.state !== 'pending') throw fail(404, 'no such pending request'); r.state = 'rejected'; r.reason = String((body && body.reason) || 'rejected by registrar').slice(0, 200); delete r.proof; this.saveRequests(); return { ok: true }; }
    if (m === 'POST' && p === '/api/admin/checkpoint') return this.serial(async () => {
      if (!['registration', 'voting'].includes(this.phase)) throw fail(409, 'election is closed');
      if (!e.registry.pending.length && e.registry.latest()) throw fail(409, 'no newly approved voters since the last checkpoint');
      const prev = e.registry.latest(); const { checkpoint } = e.registry.advanceEpoch();
      const entry = SM.checkpointEntry(e.cfg.electionId, checkpoint, prev ? e.registry.consistency(prev.logSize) : []);
      const r = await this.submitLogged({ t: 'advance', entry }); this.phase = 'voting';
      return { ok: true, epoch: checkpoint.epoch, registered: e.registry.leaves.length, height: r.height };
    });
    if (m === 'POST' && p === '/api/admin/revoke') return this.serial(async () => {
      if (this.phase !== 'voting') throw fail(409, 'revocation applies only while voting is open');
      const regNo = String((body && body.regNo) || '').trim(); const reason = String((body && body.reason) || 'unspecified').slice(0, 200);
      let rv; try { rv = await e.revoke(regNo, reason, { submit: false }); } catch (x) { throw fail(409, x.message); }
      if (!rv.ok) throw fail(422, rv.reason);
      const r = await this.submitLogged({ t: 'revoke', regNo, entry: rv.entry });
      return { ok: true, height: r.height, nullifier: rv.entry.N, note: 'ballots ordered after this entry using this credential are rejected; earlier ones stay counted' };
    });
    if (m === 'POST' && p === '/api/admin/close') return this.serial(async () => {
      if (this.phase !== 'voting') throw fail(409, 'not in voting phase');
      const entry = SM.closeEntry(e.cfg.electionId, e.ra.head()); const r = await this.submitLogged({ t: 'close', entry }); this.phase = 'closed';
      return { ok: true, height: r.height };
    });
    if (m === 'POST' && p === '/api/admin/finalize') return this.serial(async () => {
      if (this.phase !== 'closed') throw fail(409, 'close the election first');
      const tally = await this.finalize(); this.persist({ t: 'tally', tally }); this.tally = tally; this.phase = 'tallied';
      return { ok: true, counts: tally.counts, accepted: tally.accepted };
    });
    if (m === 'POST' && p === '/api/admin/resync') return this.serial(() => this.resync());
    throw fail(404, 'not found');
  }
  // ---------------------------------------------------------------- HTTP(S)
  handler() {
    const csp = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval' 'unsafe-eval' blob:; worker-src 'self' blob:; connect-src 'self' blob:; img-src 'self' data:; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
    return async (req, res) => {
      const send = (code, obj, type = 'application/json') => { const b = typeof obj === 'string' || Buffer.isBuffer(obj) ? obj : JSON.stringify(obj);
        res.writeHead(code, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': type.startsWith('application/json') ? 'no-store' : 'public, max-age=300', 'Content-Security-Policy': csp, 'X-Frame-Options': 'DENY', ...(this.tls ? { 'Strict-Transport-Security': 'max-age=31536000' } : {}) }); res.end(b); };
      try {
        const url = new URL(req.url, 'http://x');
        if (url.pathname.startsWith('/api/')) {
          const ip = req.socket.remoteAddress; const now = Date.now(); const h = (this.hits.get(ip) || []).filter((t) => now - t < 10000); h.push(now); this.hits.set(ip, h);
          if (h.length > this.rateLimit) return send(429, { error: 'too many requests' });
          if (url.pathname === '/api/admin/login' && h.length > 10) return send(429, { error: 'too many login attempts, wait 10 s' });
          let body = null;
          if (req.method === 'POST') { const chunks = []; let n = 0; for await (const c of req) { n += c.length; if (n > 2e6) return send(413, { error: 'request too large' }); chunks.push(c); } try { body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}; } catch (x) { return send(400, { error: 'invalid JSON' }); } }
          return send(200, await this.route(req, url, body));
        }
        // static: the web app, and only the browser-side proving files
        let f = null; const p = decodeURIComponent(url.pathname);
        const keyFile = /^\/keys\/(mvrf_reg_js\/mvrf_reg\.wasm|mvrf_reg\.zkey|mvrf_elig_(10|14|17|20)_js\/mvrf_elig_\2\.wasm|mvrf_elig_(10|14|17|20)\.zkey)$/.exec(p);
        if (keyFile) f = path.join(KEYS, keyFile[1]);
        else { const rel = p === '/' ? 'index.html' : p.replace(/^\/+/, ''); if (!/^[\w./-]+$/.test(rel) || rel.includes('..')) return send(404, 'not found', 'text/plain'); f = path.join(WEB, rel); }
        if (!fs.existsSync(f) || !fs.statSync(f).isFile()) return send(404, 'not found', 'text/plain');
        return send(200, fs.readFileSync(f), MIME[path.extname(f)] || 'application/octet-stream');
      } catch (x) { const st = x.status || 500; if (st === 500) console.error(x); return send(st, { error: st === 500 ? 'internal error' : x.message, reason: x.reason }); }
    };
  }
  listen(port, host) {
    const cert = env('TLS_CERT', ''), key = env('TLS_KEY', '');
    this.tls = !!(cert && key && fs.existsSync(cert) && fs.existsSync(key));
    const srv = this.tls ? https.createServer({ cert: fs.readFileSync(cert), key: fs.readFileSync(key) }, this.handler()) : http.createServer(this.handler());
    return new Promise((r) => srv.listen(port, host, () => r(srv)));
  }
}

if (require.main === module) {
  (async () => {
    const c = await Coordinator.create();
    const port = Number(env('PORT', 8443)), host = env('HOST', '0.0.0.0'); await c.listen(port, host);
    console.log(`MerkleVote-RF coordinator on ${c.tls ? 'https' : 'http'}://${host}:${port}  phase=${c.phase}  chain trust fingerprint ${c.trustFingerprint()}`);
    for (let k = 0; k < 30; k++) { try { const r = await c.resync(); console.log('chain resync:', JSON.stringify(r)); if (r.ok) break; } catch (x) { console.log('waiting for validators:', x.message); } await new Promise((r) => setTimeout(r, 3000)); }
  })().catch((e) => { console.error(e); process.exit(1); });
}
module.exports = { Coordinator };
