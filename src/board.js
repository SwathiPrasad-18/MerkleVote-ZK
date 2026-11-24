'use strict';
// Replicated bulletin board: deterministic ballot validation, RFC 6962 ballot log, quorum-certified checkpoints.
const { ed25519 } = require('@noble/curves/ed25519');
const g = require('./crypto/group'); const el = require('./crypto/elgamal'); const M = require('./merkle');
const LOG = require('./log'); const ZK = require('./zk'); const { verifyCheckpoint, logRootFr } = require('./registry');
const te = (s) => new TextEncoder().encode(s);
const hx = (b) => Buffer.from(b).toString('hex');
const entryLeaf = (entry) => LOG.leafH(Buffer.from(g.canon(entry)));
const logMessage = (E, c) => `MVZK-LOG|${E}|${c.size}|${c.rootHex}|${c.closed ? 1 : 0}|${c.prevSize}|${c.prevRootHex}`;
const ballotCtx = (E, N) => `${E}|${N}`;

// One replica's state machine. All honest replicas run identical code on identical input => identical output.
class Board {
  constructor({ config, vk, verifyEligibility = true }) {
    this.cfg = config; this.vk = vk; this.verifyElig = verifyEligibility; this.Y = g.dec(config.Y);
    this.E = BigInt(config.electionId); this.P = BigInt(config.P);
    this.ckpt = null; this.nullifiers = new Set(); this.entries = []; this.leafHashes = []; this.closed = false;
  }
  // Switch to a new committee-certified registry checkpoint (freeze policy: only the newest K is accepted).
  acceptCheckpoint(c, regConsistencyProof) {
    if (!verifyCheckpoint(c, this.cfg.committeePubs, this.cfg.committeeQuorum, this.cfg.electionId, this.cfg.P)) return { ok: false, reason: 'bad_checkpoint' };
    if (this.ckpt) {
      if (c.epoch <= this.ckpt.epoch) return { ok: false, reason: 'stale_epoch' };
      const proof = (regConsistencyProof || []).map((h) => Buffer.from(h, 'hex'));
      if (!LOG.verifyConsistency(this.ckpt.logSize, c.logSize, Buffer.from(this.ckpt.Lhex, 'hex'), Buffer.from(c.Lhex, 'hex'), proof)) return { ok: false, reason: 'registry_log_not_append_only' };
    }
    this.ckpt = c; return { ok: true };
  }
  // msg: { K, E, N, B, proof, ballot }
  async submit(msg) {
    if (this.closed) return { ok: false, reason: 'election_closed' };
    if (!this.ckpt) return { ok: false, reason: 'no_checkpoint' };
    if (String(msg.E) !== String(this.E)) return { ok: false, reason: 'wrong_election' };
    if (String(msg.K) !== this.ckpt.K) return { ok: false, reason: 'stale_or_unknown_checkpoint' };
    if (this.nullifiers.has(String(msg.N))) return { ok: false, reason: 'duplicate_nullifier' };
    const ctx = ballotCtx(msg.E, msg.N);
    if (String(msg.B) !== el.ballotDigestFr(msg.ballot, ctx).toString()) return { ok: false, reason: 'ballot_digest_mismatch' };
    if (!el.verifyBallot(this.Y, this.cfg.candidates.length, msg.ballot, ctx)) return { ok: false, reason: 'invalid_ballot_proof' };
    if (this.verifyElig && !(await ZK.verifyEligibility(this.vk, { K: msg.K, E: msg.E, N: msg.N, B: msg.B }, msg.proof))) return { ok: false, reason: 'invalid_eligibility_proof' };
    const entry = { type: 'ballot', K: String(msg.K), E: String(msg.E), N: String(msg.N), B: String(msg.B), proof: msg.proof, ballot: msg.ballot };
    return this._append(entry);
  }
  _append(entry) {
    if (entry.type === 'ballot') this.nullifiers.add(entry.N);
    this.entries.push(entry); this.leafHashes.push(entryLeaf(entry));
    return { ok: true, index: this.entries.length - 1, leafHash: hx(this.leafHashes[this.leafHashes.length - 1]) };
  }
  close() { if (this.closed) return { ok: false, reason: 'already_closed' }; const r = this._append({ type: 'close', E: String(this.E) }); this.closed = true; return r; }
  root() { return this.leafHashes.length ? hx(LOG.MTH(this.leafHashes, 0, this.leafHashes.length)) : hx(LOG.sha(Buffer.alloc(0))); }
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
  get leader() { return this.replicas.find((r) => r.mode !== 'down'); }
  _live() { return this.replicas.filter((r) => r.mode !== 'down'); }
  acceptCheckpoint(c, proof) { const res = this._live().map((r) => r.board.acceptCheckpoint(c, proof)); return res.every((x) => x.ok) ? { ok: true } : res.find((x) => !x.ok); }
  // Every live replica validates independently; the result is accepted if >= f+1 agree (honest majority of the quorum).
  async submit(msg) {
    const live = this._live(); if (live.length < this.q) return { ok: false, reason: 'no_quorum' };
    const res = await Promise.all(live.map((r) => r.board.submit(msg)));
    const key = (x) => (x.ok ? 'ok' : x.reason); const tally = {}; res.forEach((x) => { tally[key(x)] = (tally[key(x)] || 0) + 1; });
    const [top, n] = Object.entries(tally).sort((a, b) => b[1] - a[1])[0];
    if (n < this.f + 1) return { ok: false, reason: 'replicas_disagree' };
    return res.find((x) => key(x) === top);
  }
  close() { const live = this._live(); const res = live.map((r) => r.board.close()); return res[0]; }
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
  // Crash recovery: a replica that missed entries replays them from a peer through FULL validation (no trust in the peer).
  async recover(id) {
    const r = this.replicas.find((x) => x.id === id); const peer = this.replicas.filter((x) => x !== r && x.mode !== 'down').sort((a, b) => b.board.entries.length - a.board.entries.length)[0];
    if (!peer) return { ok: false, reason: 'no_peer' };
    if (peer.board.ckpt && (!r.board.ckpt || r.board.ckpt.epoch < peer.board.ckpt.epoch)) r.board.ckpt = peer.board.ckpt;
    let replayed = 0;
    for (let i = r.board.entries.length; i < peer.board.entries.length; i++) {
      const e = peer.board.entries[i]; const res = e.type === 'close' ? r.board.close() : await r.board.submit(e);
      if (!res.ok) return { ok: false, reason: 'replay_rejected:' + res.reason, at: i }; replayed++;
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
