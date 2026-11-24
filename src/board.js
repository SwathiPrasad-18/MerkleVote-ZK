'use strict';
// Replicated bulletin board (single-process model of n = 3f+1 replicas). Every replica runs the shared state
// machine in src/statemachine.js; checkpoint activations, ballots and the close marker are ordered log entries.
// NOTE: ordering here is a direct loop over in-process replicas, not a BFT protocol. Step 7 replaces it.
const { ed25519 } = require('@noble/curves/ed25519');
const g = require('./crypto/group'); const LOG = require('./log'); const SM = require('./statemachine');
const te = (s) => new TextEncoder().encode(s);
const hx = (b) => Buffer.from(b).toString('hex');
const entryLeaf = (entry) => LOG.leafH(Buffer.from(g.canon(entry)));
const logMessage = (E, c) => `MVZK-LOG|${E}|${c.size}|${c.rootHex}|${c.closed ? 1 : 0}|${c.prevSize}|${c.prevRootHex}`;
const ballotCtx = SM.ballotCtx;

class Board {
  constructor({ config, vk, verifyEligibility = true }) {
    this.cfg = config; this.vk = vk; this.verifyElig = verifyEligibility; this.E = BigInt(config.electionId);
    this.state = SM.initState(); this.entries = []; this.leafHashes = [];
  }
  get ckpt() { return this.state.ckpt; }
  get closed() { return !this.state.open; }
  get nullifiers() { return this.state.used; }
  validate(entry) { return SM.validate(this.cfg, this.vk, this.state, entry, { verifyElig: this.verifyElig }); }
  validateSync(entry) { return SM.validateSync(this.cfg, this.state, entry); }
  // Append WITHOUT validation. Honest code calls this only after validate(); tests use it to model corrupt replicas.
  _append(entry) {
    SM.apply(this.state, entry); this.entries.push(entry); this.leafHashes.push(entryLeaf(entry));
    return { ok: true, index: this.entries.length - 1, leafHash: hx(this.leafHashes[this.leafHashes.length - 1]) };
  }
  async submit(msg) { const e = SM.ballotEntry(msg); const v = await this.validate(e); return v.ok ? this._append(e) : v; }
  root() { return this.leafHashes.length ? hx(LOG.MTH(this.leafHashes, 0, this.leafHashes.length)) : hx(LOG.sha(Buffer.alloc(0))); }
  rootAt(n) { return n ? hx(LOG.MTH(this.leafHashes, 0, n)) : hx(LOG.sha(Buffer.alloc(0))); }
  inclusion(i) { return LOG.inclusion(this.leafHashes, i).map(hx); }
  consistency(m) { return m === 0 ? [] : LOG.consistency(this.leafHashes, m).map(hx); }
}

class Replica {
  constructor(id, sk, pk, board) { this.id = id; this.sk = sk; this.pk = pk; this.board = board; this.lastSigned = { size: 0, rootHex: hx(LOG.sha(Buffer.alloc(0))) }; this.mode = 'honest'; }
  // Sign (size, root) only after checking append-only consistency with what this replica signed before (sign-once rule).
  signCheckpoint() {
    const b = this.board; const size = b.entries.length; const rootHex = b.root();
    const prev = this.lastSigned;
    if (size < prev.size) return null;
    if (prev.size > 0) { const proof = b.consistency(prev.size).map((h) => Buffer.from(h, 'hex')); if (!LOG.verifyConsistency(prev.size, size, Buffer.from(prev.rootHex, 'hex'), Buffer.from(rootHex, 'hex'), proof)) return null; }
    let c = { size, rootHex, closed: b.closed, prevSize: prev.size, prevRootHex: prev.rootHex };
    if (this.mode === 'equivocate') c = { ...c, rootHex: hx(LOG.sha(Buffer.from('forged' + rootHex))) };
    this.lastSigned = { size, rootHex: c.rootHex === rootHex ? rootHex : prev.rootHex };
    return { id: this.id, ...c, sig: g.bytesToHex(ed25519.sign(te(logMessage(b.E, c)), g.hexToBytes(this.sk))) };
  }
}

class BoardCluster {
  constructor({ config, vk, f = 1, verifyEligibility = true, keys = null }) {
    this.f = f; this.n = 3 * f + 1; this.q = 2 * f + 1; this.cfg = config; this.certs = [];
    this.replicas = Array.from({ length: this.n }, (_, i) => { const sk = keys ? g.hexToBytes(keys[i]) : ed25519.utils.randomPrivateKey(); return new Replica('R' + (i + 1), g.bytesToHex(sk), g.bytesToHex(ed25519.getPublicKey(sk)), new Board({ config, vk, verifyEligibility })); });
  }
  replicaKeys() { return this.replicas.map((r) => r.sk); }
  replicaPubs() { return Object.fromEntries(this.replicas.map((r) => [r.id, r.pk])); }
  _live() { return this.replicas.filter((r) => r.mode !== 'down' && r.mode !== 'diverged'); }
  get leader() { return this._live()[0] || this.replicas[0]; }
  // An entry is committed only if at least q = 2f+1 live replicas validate it; then exactly those replicas append it.
  // Live replicas that disagreed are marked 'diverged' and must recover by validated replay.
  _commit(entry, live, res) {
    const okIdx = res.map((x, i) => (x.ok ? i : -1)).filter((i) => i >= 0);
    if (okIdx.length >= this.q) {
      let out; for (const i of okIdx) out = live[i].board._append(entry);
      res.forEach((x, i) => { if (!x.ok) live[i].mode = 'diverged'; });
      return out;
    }
    const tally = {}; res.forEach((x) => { if (!x.ok) tally[x.reason] = (tally[x.reason] || 0) + 1; });
    const top = Object.entries(tally).sort((a, b) => b[1] - a[1])[0];
    if (okIdx.length === 0 && top) return { ok: false, reason: top[0] };
    return { ok: false, reason: 'replicas_disagree', accepted: okIdx.length, needed: this.q };
  }
  async _order(entry) { const live = this._live(); if (live.length < this.q) return { ok: false, reason: 'no_quorum' }; return this._commit(entry, live, await Promise.all(live.map((r) => r.board.validate(entry)))); }
  _orderSync(entry) { const live = this._live(); if (live.length < this.q) return { ok: false, reason: 'no_quorum' }; return this._commit(entry, live, live.map((r) => r.board.validateSync(entry))); }
  submit(msg) { return this._order(SM.ballotEntry(msg)); }
  submitCheckpoint(ckpt, consistency) { return this._orderSync(SM.checkpointEntry(this.cfg.electionId, ckpt, consistency)); }
  submitRevoke(entry) { return this._orderSync(entry); }
  close(crl = null) { return this._orderSync(SM.closeEntry(this.cfg.electionId, crl)); }
  // Collect signatures; a certificate needs q signatures over the same (size, root, closed).
  finalize() {
    const sigs = this._live().map((r) => r.signCheckpoint()).filter(Boolean);
    const groups = {}; sigs.forEach((s) => { const k = `${s.size}|${s.rootHex}|${s.closed}|${s.prevSize}|${s.prevRootHex}`; (groups[k] = groups[k] || []).push(s); });
    const best = Object.values(groups).sort((a, b) => b.length - a.length)[0];
    if (!best || best.length < this.q) return { ok: false, reason: 'no_quorum_certificate', signatures: sigs.length };
    const { size, rootHex, closed, prevSize, prevRootHex } = best[0];
    const cert = { E: String(this.cfg.electionId), size, rootHex, closed, prevSize, prevRootHex, sigs: best.map((s) => ({ id: s.id, sig: s.sig })) };
    this.certs.push(cert); return { ok: true, cert };
  }
  // Recovery: the replica's log must be a prefix of the peer's; missing entries are replayed through FULL validation.
  // No peer state (checkpoint, nullifiers) is copied (fixes audit finding F-04).
  async recover(id) {
    const r = this.replicas.find((x) => x.id === id);
    const peer = this.replicas.filter((x) => x !== r && x.mode !== 'down' && x.mode !== 'diverged').sort((a, b) => b.board.entries.length - a.board.entries.length)[0];
    if (!peer) return { ok: false, reason: 'no_peer' };
    const n0 = r.board.entries.length;
    if (n0 > peer.board.entries.length || r.board.root() !== peer.board.rootAt(n0)) return { ok: false, reason: 'not_a_prefix' };
    let replayed = 0;
    for (let i = n0; i < peer.board.entries.length; i++) {
      const e = peer.board.entries[i]; const v = await r.board.validate(e);
      if (!v.ok) return { ok: false, reason: 'replay_rejected:' + v.reason, at: i };
      r.board._append(e); replayed++;
    }
    if (r.board.root() !== peer.board.root()) return { ok: false, reason: 'root_diverged' };
    r.mode = 'honest'; return { ok: true, replayed };
  }
  consistency(m) { return this.leader.board.consistency(m); }
  entries() { return this.leader.board.entries; }
}
// Verify a log certificate against the replica public keys.
function verifyCert(cert, replicaPubs, q) {
  try {
    const msg = te(logMessage(cert.E, cert)); const seen = new Set();
    for (const s of cert.sigs) { const pub = replicaPubs[s.id]; if (!pub || seen.has(s.id)) continue; if (ed25519.verify(g.hexToBytes(s.sig), msg, g.hexToBytes(pub))) seen.add(s.id); }
    return seen.size >= q;
  } catch (e) { return false; }
}
module.exports = { Board, Replica, BoardCluster, verifyCert, entryLeaf, ballotCtx, logMessage };
