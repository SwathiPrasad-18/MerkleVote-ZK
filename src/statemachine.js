'use strict';
// Shared, deterministic ballot-log state machine (MerkleVote-RF step 2).
// Board replicas, trustees and public auditors all run THIS code, so an entry is "accepted" at audit time
// exactly when it was acceptable at its position in the log (revocation-linearizable acceptance, RLA).
// Registry checkpoints are ordered log entries: the position of a checkpoint entry is its activation point.
const el = require('./crypto/elgamal'); const LOG = require('./log'); const ZK = require('./zk');
const { verifyCheckpoint } = require('./checkpoint');
const { ed25519 } = require('@noble/curves/ed25519'); const X = require('./rf/escrow'); const { issueRecord } = require('./registry');
const te = (x) => new TextEncoder().encode(x);
const hexb = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
// Escrow-mode messages. A revocation request is signed by the revocation policy key (POL); the CRL head by RA members.
const reqMessage = (E, r) => `MVRF-REVOKE|${E}|${r.serial}|${r.index}|${r.reasonDigest}`;
const crlMessage = (E, h) => `MVRF-CRL|${E}|${h.size}|${h.rootHex}`;
const crlRoot = (reqStrings) => (reqStrings.length ? Buffer.from(LOG.MTH(reqStrings.map((x) => LOG.leafH(Buffer.from(x))), 0, reqStrings.length)).toString('hex') : '');
function quorumSigned(msg, sigs, pubs, q) { const seen = new Set(); for (const s of sigs || []) { const pk = pubs[s.id]; if (!pk || seen.has(s.id)) continue; try { if (ed25519.verify(hexb(s.sig), te(msg), hexb(pk))) seen.add(s.id); } catch (x) { /* invalid */ } } return seen.size >= q; }

const ballotCtx = (E, N) => `${E}|${N}`;
const initState = () => ({ ckpt: null, ckpts: [], Kset: new Set(), used: new Set(), revoked: new Set(), revokedIdx: new Set(), revReqs: [], open: true });

const ballotEntry = (m) => ({ type: 'ballot', K: String(m.K), E: String(m.E), N: String(m.N), B: String(m.B), proof: m.proof, ballot: m.ballot });
const checkpointEntry = (E, ckpt, consistency) => ({ type: 'checkpoint', E: String(E), ckpt, consistency: consistency || [] });
const closeEntry = (E, crl) => (crl ? { type: 'close', E: String(E), crl } : { type: 'close', E: String(E) });

// Checks that need no proof verification (checkpoint, close, and the cheap prefix of ballot checks). Synchronous.
function validateSync(cfg, s, e) {
  try {
    if (!e || typeof e !== 'object') return { ok: false, reason: 'malformed_entry' };
    if (!s.open) return { ok: false, reason: 'election_closed' };
    if (String(e.E) !== String(cfg.electionId)) return { ok: false, reason: 'wrong_election' };
    if (e.type === 'checkpoint') {
      const c = e.ckpt;
      if (!verifyCheckpoint(c, cfg.committeePubs, cfg.committeeQuorum, cfg.electionId, cfg.P, cfg.mode)) return { ok: false, reason: 'bad_checkpoint' };
      if (!s.ckpt) return c.epoch === 1 ? { ok: true } : { ok: false, reason: 'epoch_gap' };
      if (c.epoch <= s.ckpt.epoch) return { ok: false, reason: 'stale_epoch' };
      if (c.epoch !== s.ckpt.epoch + 1) return { ok: false, reason: 'epoch_gap' };
      const proof = (e.consistency || []).map((h) => Buffer.from(h, 'hex'));
      if (!LOG.verifyConsistency(s.ckpt.logSize, c.logSize, Buffer.from(s.ckpt.Lhex, 'hex'), Buffer.from(c.Lhex, 'hex'), proof)) return { ok: false, reason: 'registry_log_not_append_only' };
      return { ok: true };
    }
    const escrow = cfg.mode === 'escrow';
    if (e.type === 'close') {
      if (!escrow) return { ok: true };
      // CRL completeness: every revocation request the RA committed to must already be activated in this log.
      const h = e.crl; if (!h || !quorumSigned(crlMessage(cfg.electionId, h), h.sigs, cfg.raSignPubs, cfg.ra.t)) return { ok: false, reason: 'bad_crl_head' };
      if (h.size !== s.revReqs.length || h.rootHex !== crlRoot(s.revReqs)) return { ok: false, reason: 'crl_not_fully_activated' };
      return { ok: true };
    }
    if (e.type === 'revoke') {
      if (!escrow) return { ok: false, reason: 'unknown_entry_type' };
      if (!s.ckpt) return { ok: false, reason: 'no_checkpoint' };
      const r = e.req; if (!r || r.index !== e.index) return { ok: false, reason: 'malformed_entry' };
      if (!quorumSigned(reqMessage(cfg.electionId, r), [{ id: 'POL', sig: r.sig }], { POL: cfg.polPub }, 1)) return { ok: false, reason: 'bad_revocation_request' };
      if (r.serial !== s.revReqs.length + 1) return { ok: false, reason: 'revocation_out_of_order' };
      if (s.revokedIdx.has(e.index)) return { ok: false, reason: 'already_revoked' };
      // bind (index, c, escrow) to the registration log of an activated checkpoint
      const cp = s.ckpts.find((x) => x.logSize === e.logSize); if (!cp) return { ok: false, reason: 'unknown_registry_size' };
      const lf = LOG.leafH(Buffer.from(issueRecord(e.index, e.c, { U: e.U, ct: e.ct, pd: e.pd })));
      if (!LOG.verifyInclusion(lf, e.logIndex, e.logSize, (e.inclusion || []).map((x) => Buffer.from(x, 'hex')), Buffer.from(cp.Lhex, 'hex'))) return { ok: false, reason: 'escrow_not_registered' };
      const N = X.recoverNullifier({ shares: e.shares, publicShares: cfg.ra.publicShares, t: cfg.ra.t, U: e.U, ct: e.ct, E: cfg.electionId, c: e.c, ctx: X.raCtx(cfg.electionId, e.index) });
      if (N === null) return { ok: false, reason: 'insufficient_valid_shares' };
      if (N !== String(e.N)) return { ok: false, reason: 'nullifier_mismatch' };
      return { ok: true };
    }
    if (e.type === 'ballot') {
      if (!s.ckpt) return { ok: false, reason: 'no_checkpoint' };
      if (escrow) { if (!s.Kset.has(String(e.K))) return { ok: false, reason: 'unknown_checkpoint' }; if (s.revoked.has(String(e.N))) return { ok: false, reason: 'revoked_nullifier' }; }
      else if (String(e.K) !== s.ckpt.K) return { ok: false, reason: 'stale_or_unknown_checkpoint' };
      if (s.used.has(String(e.N))) return { ok: false, reason: 'duplicate_nullifier' };
      return { ok: true, pending: true };
    }
    return { ok: false, reason: 'unknown_entry_type' };
  } catch (x) { return { ok: false, reason: 'malformed_entry' }; }
}

// `cache` (optional Map) memoises the CRYPTOGRAPHIC verdict of a ballot per entry `key`: it depends only on (cfg, entry),
// never on the log state, so a replica that sees a tx at CheckTx, recheck and FinalizeBlock verifies its proofs once.
// The state rules (validateSync: checkpoint known, nullifier unused, not revoked, election open) always run.
async function validate(cfg, vk, s, e, { verifyElig = true, cache = null, key = null } = {}) {
  const v = validateSync(cfg, s, e);
  if (!v.ok || !v.pending) return v;
  if (cache && key && cache.has(key)) return cache.get(key);
  const r = await verifyBallotCrypto(cfg, vk, e, verifyElig);
  if (cache && key) { if (cache.size >= 200000) cache.delete(cache.keys().next().value); cache.set(key, r); }
  return r;
}
async function verifyBallotCrypto(cfg, vk, e, verifyElig) {
  try {
    const ctx = ballotCtx(e.E, e.N);
    if (String(e.B) !== el.ballotDigestFr(e.ballot, ctx).toString()) return { ok: false, reason: 'ballot_digest_mismatch' };
    if (!el.verifyBallot(require('./crypto/group').dec(cfg.Y), cfg.candidates.length, e.ballot, ctx)) return { ok: false, reason: 'invalid_ballot_proof' };
    if (verifyElig && !(await ZK.verifyEligibility(vk, { K: e.K, E: e.E, N: e.N, B: e.B }, e.proof))) return { ok: false, reason: 'invalid_eligibility_proof' };
    return { ok: true };
  } catch (x) { return { ok: false, reason: 'malformed_entry' }; }
}

function apply(s, e) {
  if (e.type === 'checkpoint') { s.ckpt = e.ckpt; s.ckpts.push(e.ckpt); s.Kset.add(String(e.ckpt.K)); }
  else if (e.type === 'revoke') { s.revoked.add(String(e.N)); s.revokedIdx.add(e.index); s.revReqs.push(reqMessage(e.E, e.req)); }
  else if (e.type === 'ballot') s.used.add(String(e.N));
  else if (e.type === 'close') s.open = false;
}
module.exports = { reqMessage, crlMessage, crlRoot, ballotCtx, initState, ballotEntry, checkpointEntry, closeEntry, validateSync, validate, apply };
