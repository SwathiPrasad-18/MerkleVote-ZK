'use strict';
// Trustee: holds one threshold key share. Decrypts ONLY the aggregate of a quorum-certified, closed,
// independently re-verified ballot log, and at most once per election ("finalization-bound tally").
const g = require('./crypto/group'); const el = require('./crypto/elgamal'); const dkg = require('./crypto/dkg');
const M = require('./merkle'); const LOG = require('./log'); const ZK = require('./zk');
const { verifyCheckpoint } = require('./registry'); const { verifyCert, entryLeaf, ballotCtx } = require('./board');

// Pure audit routine shared by trustees and public auditors: returns {ok, reason, aggregate, accepted, rejected}.
async function auditBallotLog({ cfg, vk, cert, entries, replicaPubs, quorum, checkpoints, verifyElig = true }) {
  if (!verifyCert(cert, replicaPubs, quorum)) return { ok: false, reason: 'bad_log_certificate' };
  if (!cert.closed) return { ok: false, reason: 'log_not_closed' };
  if (entries.length !== cert.size) return { ok: false, reason: 'size_mismatch' };
  const leaves = entries.map(entryLeaf);
  const root = Buffer.from(LOG.MTH(leaves, 0, leaves.length)).toString('hex');
  if (root !== cert.rootHex) return { ok: false, reason: 'root_mismatch' };
  const last = entries[entries.length - 1]; if (!last || last.type !== 'close') return { ok: false, reason: 'missing_close_marker' };
  const allowedK = new Map();
  for (const c of checkpoints) { if (!verifyCheckpoint(c, cfg.committeePubs, cfg.committeeQuorum, cfg.electionId, cfg.P)) return { ok: false, reason: 'bad_registry_checkpoint' }; allowedK.set(c.K, c); }
  const Y = g.dec(cfg.Y), nC = cfg.candidates.length; const seen = new Set(); let agg = null; let accepted = 0; const rejected = [];
  for (let i = 0; i < entries.length - 1; i++) {
    const e = entries[i]; let why = null;
    if (e.type !== 'ballot') why = 'unexpected_entry';
    else if (e.E !== cfg.electionId) why = 'wrong_election';
    else if (!allowedK.has(e.K)) why = 'unknown_checkpoint';
    else if (seen.has(e.N)) why = 'duplicate_nullifier';
    else if (e.B !== el.ballotDigestFr(e.ballot, ballotCtx(e.E, e.N)).toString()) why = 'digest_mismatch';
    else if (!el.verifyBallot(Y, nC, e.ballot, ballotCtx(e.E, e.N))) why = 'bad_ballot_proof';
    else if (verifyElig && !(await ZK.verifyEligibility(vk, { K: e.K, E: e.E, N: e.N, B: e.B }, e.proof))) why = 'bad_eligibility_proof';
    if (why) { rejected.push({ index: i, reason: why }); continue; }
    seen.add(e.N); accepted++;
    const cts = e.ballot.cts.map(el.ctFromHex);
    agg = agg ? agg.map((a, k) => ({ c1: g.add(a.c1, cts[k].c1), c2: g.add(a.c2, cts[k].c2) })) : cts;
  }
  if (!agg) agg = Array.from({ length: nC }, () => ({ c1: g.O, c2: g.O }));
  return { ok: true, aggregate: agg.map(el.ctToHex), accepted, rejected };
}

class Trustee {
  constructor({ index, share, cfg, vk, replicaPubs, quorum }) { this.index = index; this.share = share; this.cfg = cfg; this.vk = vk; this.replicaPubs = replicaPubs; this.quorum = quorum; this.releasedRoot = null; }
  async decryptShare({ cert, entries, checkpoints }) {
    if (this.releasedRoot && this.releasedRoot !== cert.rootHex) return { ok: false, reason: 'already_released_for_different_log' };
    const a = await auditBallotLog({ cfg: this.cfg, vk: this.vk, cert, entries, replicaPubs: this.replicaPubs, quorum: this.quorum, checkpoints });
    if (!a.ok) return a;
    this.releasedRoot = cert.rootHex;
    const ctx = 'dec|' + this.cfg.electionId + '|' + cert.rootHex;
    const parts = dkg.partialDecrypt(this.index, this.share, this.cfg.publicShares[this.index], a.aggregate.map((c) => c.c1), ctx);
    return { ok: true, index: this.index, parts, aggregate: a.aggregate, accepted: a.accepted, rejected: a.rejected };
  }
}

// Combine verified partials into a public, independently checkable tally.
function combineTally({ cfg, aggregate, partials, rootHex }) {
  const ctx = 'dec|' + cfg.electionId + '|' + rootHex; const good = {};
  for (const p of partials) if (dkg.verifyPartial(p.index, cfg.publicShares[p.index], aggregate.map((c) => c.c1), p.parts, ctx)) good[p.index] = p.parts;
  if (Object.keys(good).length < cfg.t) return { ok: false, reason: 'not_enough_valid_partials', valid: Object.keys(good).length };
  const subset = Object.fromEntries(Object.entries(good).sort((a, b) => a[0] - b[0]).slice(0, cfg.t));
  const Ms = dkg.combine(aggregate.map((c) => c.c2), subset);
  const counts = Ms.map((m) => dkg.dlogSmall(m, cfg.maxVoters));
  if (counts.some((c) => c === null)) return { ok: false, reason: 'dlog_out_of_range' };
  return { ok: true, counts, used: Object.keys(subset).map(Number) };
}
module.exports = { Trustee, auditBallotLog, combineTally };
