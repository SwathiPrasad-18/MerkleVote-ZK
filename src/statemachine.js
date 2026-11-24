'use strict';
// Shared, deterministic ballot-log state machine (MerkleVote-RF step 2).
// Board replicas, trustees and public auditors all run THIS code, so an entry is "accepted" at audit time
// exactly when it was acceptable at its position in the log (revocation-linearizable acceptance, RLA).
// Registry checkpoints are ordered log entries: the position of a checkpoint entry is its activation point.
const el = require('./crypto/elgamal'); const LOG = require('./log'); const ZK = require('./zk');
const { verifyCheckpoint } = require('./checkpoint');

const ballotCtx = (E, N) => `${E}|${N}`;
const initState = () => ({ ckpt: null, ckpts: [], used: new Set(), open: true });

const ballotEntry = (m) => ({ type: 'ballot', K: String(m.K), E: String(m.E), N: String(m.N), B: String(m.B), proof: m.proof, ballot: m.ballot });
const checkpointEntry = (E, ckpt, consistency) => ({ type: 'checkpoint', E: String(E), ckpt, consistency: consistency || [] });
const closeEntry = (E) => ({ type: 'close', E: String(E) });

// Checks that need no proof verification (checkpoint, close, and the cheap prefix of ballot checks). Synchronous.
function validateSync(cfg, s, e) {
  try {
    if (!e || typeof e !== 'object') return { ok: false, reason: 'malformed_entry' };
    if (!s.open) return { ok: false, reason: 'election_closed' };
    if (String(e.E) !== String(cfg.electionId)) return { ok: false, reason: 'wrong_election' };
    if (e.type === 'checkpoint') {
      const c = e.ckpt;
      if (!verifyCheckpoint(c, cfg.committeePubs, cfg.committeeQuorum, cfg.electionId, cfg.P)) return { ok: false, reason: 'bad_checkpoint' };
      if (!s.ckpt) return c.epoch === 1 ? { ok: true } : { ok: false, reason: 'epoch_gap' };
      if (c.epoch <= s.ckpt.epoch) return { ok: false, reason: 'stale_epoch' };
      if (c.epoch !== s.ckpt.epoch + 1) return { ok: false, reason: 'epoch_gap' };
      const proof = (e.consistency || []).map((h) => Buffer.from(h, 'hex'));
      if (!LOG.verifyConsistency(s.ckpt.logSize, c.logSize, Buffer.from(s.ckpt.Lhex, 'hex'), Buffer.from(c.Lhex, 'hex'), proof)) return { ok: false, reason: 'registry_log_not_append_only' };
      return { ok: true };
    }
    if (e.type === 'close') return { ok: true };
    if (e.type === 'ballot') {
      if (!s.ckpt) return { ok: false, reason: 'no_checkpoint' };
      if (String(e.K) !== s.ckpt.K) return { ok: false, reason: 'stale_or_unknown_checkpoint' };
      if (s.used.has(String(e.N))) return { ok: false, reason: 'duplicate_nullifier' };
      return { ok: true, pending: true };
    }
    return { ok: false, reason: 'unknown_entry_type' };
  } catch (x) { return { ok: false, reason: 'malformed_entry' }; }
}

async function validate(cfg, vk, s, e, { verifyElig = true } = {}) {
  const v = validateSync(cfg, s, e);
  if (!v.ok || !v.pending) return v;
  try {
    const ctx = ballotCtx(e.E, e.N);
    if (String(e.B) !== el.ballotDigestFr(e.ballot, ctx).toString()) return { ok: false, reason: 'ballot_digest_mismatch' };
    if (!el.verifyBallot(require('./crypto/group').dec(cfg.Y), cfg.candidates.length, e.ballot, ctx)) return { ok: false, reason: 'invalid_ballot_proof' };
    if (verifyElig && !(await ZK.verifyEligibility(vk, { K: e.K, E: e.E, N: e.N, B: e.B }, e.proof))) return { ok: false, reason: 'invalid_eligibility_proof' };
    return { ok: true };
  } catch (x) { return { ok: false, reason: 'malformed_entry' }; }
}

function apply(s, e) {
  if (e.type === 'checkpoint') { s.ckpt = e.ckpt; s.ckpts.push(e.ckpt); }
  else if (e.type === 'ballot') s.used.add(String(e.N));
  else if (e.type === 'close') s.open = false;
}
module.exports = { ballotCtx, initState, ballotEntry, checkpointEntry, closeEntry, validateSync, validate, apply };
