'use strict';
// Dependency-free HTTP server (node:http). Event-sourced: every state change is appended to events.jsonl and
// replayed on start-up, so the election survives restarts. Voter endpoints are public; admin endpoints need a token.
const http = require('http'); const fs = require('fs'); const path = require('path'); const crypto = require('crypto');
const { Election } = require('../src/election'); const LOG = require('../src/log'); const { BiometricDesk, SimulatedScanner, R307Scanner } = require('../hardware/biometric');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.wasm': 'application/wasm', '.zkey': 'application/octet-stream' };
const PUB = path.join(__dirname, '..', 'public'), BUILD = path.join(__dirname, '..', 'build');

class App {
  static async create({ dataDir, adminToken, electionParams, scanner, verifyEligibility = true }) {
    const a = new App(); a.dataDir = dataDir; fs.mkdirSync(dataDir, { recursive: true });
    a.adminToken = adminToken || crypto.randomBytes(16).toString('hex');
    const secretsFile = path.join(dataDir, 'secrets.json'), eventsFile = path.join(dataDir, 'events.jsonl');
    let params = electionParams, secrets = null, events = [];
    if (fs.existsSync(secretsFile)) { const s = JSON.parse(fs.readFileSync(secretsFile, 'utf8')); params = s.params; secrets = s.secrets; a.bioSecret = s.bioSecret; }
    a.bioSecret = a.bioSecret || crypto.randomBytes(32).toString('hex');
    a.election = await Election.create({ ...params, verifyEligibility, secrets });
    if (!secrets) fs.writeFileSync(secretsFile, JSON.stringify({ params, secrets: a.election.exportSecrets(), bioSecret: a.bioSecret }), { mode: 0o600 });
    if (fs.existsSync(eventsFile)) events = fs.readFileSync(eventsFile, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
    a.eventsFile = eventsFile; a.replaying = true;
    for (const ev of events) await a.apply(ev);
    a.replaying = false; a.events = events.length;
    a.desk = new BiometricDesk({ scanner: scanner || new SimulatedScanner(), secret: a.bioSecret });
    a.hits = new Map(); a.queue = Promise.resolve();
    return a;
  }
  async apply(ev) {
    const e = this.election;
    switch (ev.t) {
      case 'register': return e.registry.register(ev);
      case 'revoke': return e.registry.revoke(ev.regNo);
      case 'advance': return e.openOrAdvance();
      case 'vote': { const r = await e.cluster.submit(ev.msg); if (!r.ok) throw new Error('replay: ballot rejected ' + r.reason); return r; }
      case 'close': return e.close();
      case 'finalize': return e.finalize();
      default: throw new Error('unknown event ' + ev.t);
    }
  }
  persist(ev) { if (!this.replaying) fs.appendFileSync(this.eventsFile, JSON.stringify(ev) + '\n'); }
  serial(fn) { const p = this.queue.then(fn, fn); this.queue = p.catch(() => {}); return p; } // one state change at a time

  status() { const e = this.election; const cp = e.registry.latest(); return { name: e.cfg.name, phase: e.phase, candidates: e.cfg.candidates, depth: e.cfg.depth, epoch: cp ? cp.epoch : 0, enrolled: e.registry.leaves.length + e.registry.pending.filter((p) => p.type === 'issue').length, active: e.registry.activeCount(), ballots: e.cluster.leader.board.nullifiers.size, trustees: { n: e.cfg.n, t: e.cfg.t }, replicas: { n: e.cluster.n, f: e.cluster.f }, scanner: this.desk.scanner.kind }; }

  async route(req, url, body) {
    const e = this.election; const m = req.method, p = url.pathname;
    const admin = () => { const t = req.headers['x-admin-token'] || ''; if (t.length !== this.adminToken.length || !crypto.timingSafeEqual(Buffer.from(t), Buffer.from(this.adminToken))) { const err = new Error('admin token required'); err.status = 401; throw err; } };
    if (m === 'GET' && p === '/api/status') return this.status();
    if (m === 'GET' && p === '/api/public') return e.publicView();
    if (m === 'GET' && p === '/api/board') { const b = e.cluster.leader.board; return { size: b.entries.length, root: b.root(), certs: e.cluster.certs, closed: b.closed, entries: e.cluster.entries() }; }
    if (m === 'GET' && p.startsWith('/api/board/inclusion/')) { const i = Number(p.split('/').pop()); const b = e.cluster.leader.board; if (!(i >= 0 && i < b.entries.length)) { const er = new Error('out of range'); er.status = 404; throw er; } return { index: i, size: b.entries.length, root: b.root(), proof: b.inclusion(i), leafHash: Buffer.from(b.leafHashes[i]).toString('hex') }; }
    if (m === 'GET' && p === '/api/tally') { if (!e.tally) return { ready: false }; return { ready: true, counts: e.tally.counts, candidates: e.cfg.candidates, accepted: e.tally.accepted, rejected: e.tally.rejected.length, usedTrustees: e.tally.usedTrustees }; }
    if (m === 'GET' && p === '/api/audit') { if (!e.tally) return { ok: false, reason: 'not_tallied' }; const cert = e.cluster.certs[e.cluster.certs.length - 1];
      const r = await Election.verifyPublic({ cfg: e.cfg, vk: e.vk, replicaPubs: e.cluster.replicaPubs(), quorum: e.cluster.q, checkpoints: e.registry.checkpoints, cert, entries: e.cluster.entries(), tally: e.tally, issuance: e.cfg.mode === 'escrow' ? e.registry.publicIssuance() : undefined }); return r; }
    if (m === 'GET' && p === '/api/export') return { config: e.cfg, vk: e.vk, replicaPubs: e.cluster.replicaPubs(), quorum: e.cluster.q, checkpoints: e.registry.checkpoints, cert: e.cluster.certs[e.cluster.certs.length - 1] || null, entries: e.cluster.entries(), tally: e.tally };

    if (m === 'POST' && p === '/api/vote') return this.serial(async () => {
      if (e.phase !== 'voting') { const er = new Error('voting is not open'); er.status = 409; throw er; }
      const r = await e.cluster.submit(body.msg || body); if (r.ok) { this.persist({ t: 'vote', msg: body.msg || body }); } else { const er = new Error(r.reason); er.status = 422; er.reason = r.reason; throw er; }
      return { ok: true, index: r.index, leafHash: r.leafHash };
    });
    if (m === 'POST' && p === '/api/admin/enroll') { admin(); return this.serial(async () => {
      if (e.phase !== 'registration' && e.phase !== 'voting') { const er = new Error('registration closed'); er.status = 409; throw er; }
      const d = await this.desk.enroll(body.finger); if (d.duplicate) { const er = new Error('this person is already enrolled'); er.status = 409; throw er; }
      const ev = { t: 'register', regNo: String(body.regNo), bioTag: d.bioTag, commitment: String(body.commitment) };
      let r; try { r = await this.apply(ev); } catch (x) { x.status = 409; throw x; }
      this.persist(ev); return { ok: true, index: r.index, note: 'effective from the next epoch (POST /api/admin/open)' }; }); }
    if (m === 'POST' && p === '/api/admin/revoke') { admin(); return this.serial(async () => { let r; try { r = await this.apply({ t: 'revoke', regNo: String(body.regNo) }); } catch (x) { x.status = 409; throw x; } this.persist({ t: 'revoke', regNo: String(body.regNo) }); return { ok: true, index: r.index }; }); }
    if (m === 'POST' && p === '/api/admin/open') { admin(); return this.serial(async () => { if (e.phase === 'closed' || e.phase === 'tallied') { const er = new Error('election closed'); er.status = 409; throw er; } const r = await this.apply({ t: 'advance' }); this.persist({ t: 'advance' }); return { ok: true, epoch: r.checkpoint.epoch, deltaNodes: r.delta.length }; }); }
    if (m === 'POST' && p === '/api/admin/close') { admin(); return this.serial(async () => { if (e.phase !== 'voting') { const er = new Error('not in voting phase'); er.status = 409; throw er; } const c = await this.apply({ t: 'close' }); this.persist({ t: 'close' }); return { ok: true, size: c.size, root: c.rootHex, signatures: c.sigs.length }; }); }
    if (m === 'POST' && p === '/api/admin/finalize') { admin(); return this.serial(async () => { if (e.phase !== 'closed') { const er = new Error('close the election first'); er.status = 409; throw er; } const r = await this.apply({ t: 'finalize' }); if (!r.ok) { const er = new Error(r.reason); er.status = 422; throw er; } this.persist({ t: 'finalize' }); return { ok: true, counts: r.counts, accepted: r.accepted, rejected: r.rejected.length }; }); }
    const er = new Error('not found'); er.status = 404; throw er;
  }

  handler() {
    return async (req, res) => {
      const send = (code, obj, type = 'application/json') => { const b = typeof obj === 'string' || Buffer.isBuffer(obj) ? obj : JSON.stringify(obj); res.writeHead(code, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store' }); res.end(b); };
      try {
        const url = new URL(req.url, 'http://x');
        if (url.pathname.startsWith('/api/')) {
          const ip = req.socket.remoteAddress; const now = Date.now(); const h = (this.hits.get(ip) || []).filter((t) => now - t < 10000); h.push(now); this.hits.set(ip, h);
          if (h.length > 300) return send(429, { error: 'rate limit' });
          let body = {}; if (req.method === 'POST') { const chunks = []; let n = 0; for await (const c of req) { n += c.length; if (n > 2e6) return send(413, { error: 'body too large' }); chunks.push(c); } try { body = JSON.parse(Buffer.concat(chunks).toString() || '{}'); } catch (x) { return send(400, { error: 'invalid json' }); } }
          return send(200, await this.route(req, url, body));
        }
        // static files (public/ and build/ for the circuit artefacts)
        let rel = decodeURIComponent(url.pathname); if (rel === '/') rel = '/index.html';
        const base = rel.startsWith('/build/') ? BUILD : PUB; const file = path.normalize(path.join(base, rel.startsWith('/build/') ? rel.slice(7) : rel));
        if (!file.startsWith(base)) return send(403, { error: 'forbidden' });
        if (!fs.existsSync(file) || fs.statSync(file).isDirectory()) return send(404, { error: 'not found' });
        res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; connect-src 'self'; worker-src 'self' blob:; img-src 'self' data:", 'Cache-Control': 'no-cache' });
        fs.createReadStream(file).pipe(res);
      } catch (err) { send(err.status || 500, { error: err.message, reason: err.reason }); }
    };
  }
  listen(port = 8080, host = '127.0.0.1') { this.server = http.createServer(this.handler()); return new Promise((r) => this.server.listen(port, host, () => r(this.server.address().port))); }
  close() { return new Promise((r) => (this.server ? this.server.close(r) : r())); }
}
module.exports = { App };
