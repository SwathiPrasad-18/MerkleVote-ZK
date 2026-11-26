'use strict';
const { auditIssuance } = require('./rf/issuance_audit');
// Trustee: holds one threshold key share. Decrypts ONLY the aggregate of a quorum-certified, closed,
// independently re-verified ballot log, and at most once per election ("finalization-bound tally").
const g = require('./crypto/group'); const el = require('./crypto/elgamal'); const dkg = require('./crypto/dkg');
const M = require('./merkle'); const LOG = require('./log'); const ZK = require('./zk');
const { verifyCert, entryLeaf } = require('./board'); const SM = require('./statemachine');

// Pure audit routine shared by trustees and public auditors. It replays the certified log through the SAME state
// machine the replicas run (src/statemachine.js) and FAILS CLOSED on the first entry that was not acceptable at its
// position (e.g. a ballot under a checkpoint retired earlier in the log, a forked checkpoint, an entry after close).
// `checkpoints` is accepted for API compatibility but ignored: the checkpoints that count are the ones ordered in the log.
// `anchor` = { rootHex } of a log root the caller has authenticated itself (CometBFT: the AppHash in a header signed by
// > 2/3 of the genesis validators, deploy/chain.js). It replaces the in-process board certificate.
async function auditBallotLog({ cfg, vk, cert, entries, replicaPubs, quorum, verifyElig = true, issuance, anchor, regVk }) {
  if (anchor) cert = { size: entries.length, rootHex: String(anchor.rootHex).toLowerCase(), closed: true };
  else { if (!verifyCert(cert, replicaPubs, quorum)) return { ok: false, reason: 'bad_log_certificate' };
    if (!cert.closed) return { ok: false, reason: 'log_not_closed' }; }
  if (entries.length !== cert.size) return { ok: false, reason: 'size_mismatch' };
  const leaves = entries.map(entryLeaf);
  const root = Buffer.from(LOG.MTH(leaves, 0, leaves.length)).toString('hex');
  if (root !== cert.rootHex) return { ok: false, reason: 'root_mismatch' };
  const last = entries[entries.length - 1]; if (!last || last.type !== 'close') return { ok: false, reason: 'missing_close_marker' };
  const nC = cfg.candidates.length; const s = SM.initState(); let agg = null; let accepted = 0;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]; const v = await SM.validate(cfg, vk, s, e, { verifyElig });
    if (!v.ok) return { ok: false, reason: `invalid_entry_${i}_${v.reason}`, index: i };
    SM.apply(s, e);
    if (e.type === 'ballot') {
      accepted++; const cts = e.ballot.cts.map(el.ctFromHex);
      agg = agg ? agg.map((a, k) => ({ c1: g.add(a.c1, cts[k].c1), c2: g.add(a.c2, cts[k].c2) })) : cts;
    }
  }
  if (cfg.mode === 'escrow') {   // fail closed: the issuance log must be public and every escrow must carry a valid REG proof
    const ia = await auditIssuance({ cfg, issuance, regVk, checkpoints: entries.filter((x) => x.type === 'checkpoint').map((x) => x.ckpt) });
    if (!ia.ok) return { ok: false, reason: 'issuance_' + ia.reason };
  }
  if (!agg) agg = Array.from({ length: nC }, () => ({ c1: g.O, c2: g.O }));
  return { ok: true, aggregate: agg.map(el.ctToHex), accepted, rejected: [], checkpointsActivated: s.ckpts.length };
}

class Trustee {
  constructor({ index, share, cfg, vk, replicaPubs, quorum }) { this.index = index; this.share = share; this.cfg = cfg; this.vk = vk; this.replicaPubs = replicaPubs; this.quorum = quorum; this.releasedRoot = null; }
  async decryptShare({ cert, entries, checkpoints, issuance, anchor }) {
    if (anchor) cert = { size: entries.length, rootHex: String(anchor.rootHex).toLowerCase(), closed: true };
    if (this.releasedRoot && this.releasedRoot !== cert.rootHex) return { ok: false, reason: 'already_released_for_different_log' };
    const a = await auditBallotLog({ cfg: this.cfg, vk: this.vk, cert, entries, replicaPubs: this.replicaPubs, quorum: this.quorum, checkpoints, issuance, anchor });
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
