'use strict';
// Revocation authorities (in-process model of m members, threshold t). Each member holds a BabyJubJub key share
// (for escrow decryption) and an Ed25519 key (for signing CRL heads). The CRL is an RFC 6962 log of POL-signed requests.
const { ed25519 } = require('@noble/curves/ed25519'); const g = require('../crypto/group');
const X = require('./escrow'); const SM = require('../statemachine'); const ZR = require('./zkrf'); const LOG = require('../log');
const { verifyCheckpoint } = require('../checkpoint'); const { issueRecord } = require('../registry');
class RevocationAuthorities {
  constructor({ E, m = 5, t = 3, dkg = null, signKeys = null }) {
    this.E = String(E); this.m = m; this.t = t; this.dkg = dkg || X.runRaDkg(m, t, 'ra|' + E);
    this.signKeys = signKeys || Array.from({ length: m }, () => g.bytesToHex(ed25519.utils.randomPrivateKey()));
    this.crl = []; // request objects in serial order
    this.decrypted = new Set();
  }
  // Honest-member check BEFORE any decryption share is released (closes the decryption-oracle attack, SECURITY_PROOFS.md §5):
  // the target must be an issue record in a committee-certified issuance log, and its published REG proof must verify,
  // i.e. whoever created U knows rho with U = rho*B8. One decryption per index.
  async checkTarget(cfg, tg) {
    if (this.decrypted.has(tg.index)) return { ok: false, reason: 'already_decrypted' };
    const cp = tg.checkpoint; if (!cp || cp.logSize !== tg.logSize || !verifyCheckpoint(cp, cfg.committeePubs, cfg.committeeQuorum, cfg.electionId, cfg.P, cfg.mode)) return { ok: false, reason: 'uncertified_issuance_log' };
    const lf = LOG.leafH(Buffer.from(issueRecord(tg.index, tg.c, { U: tg.U, ct: tg.ct, pd: tg.pd })));
    if (!LOG.verifyInclusion(lf, tg.logIndex, tg.logSize, (tg.inclusion || []).map((x) => Buffer.from(x, 'hex')), Buffer.from(cp.Lhex, 'hex'))) return { ok: false, reason: 'escrow_not_registered' };
    if (!tg.proof || g.sha256Hex(g.canon(tg.proof)) !== tg.pd || !X.checkEscrowPublic({ U: tg.U, ct: tg.ct })) return { ok: false, reason: 'invalid_registration_proof' };
    if (!(await ZR.verify(ZR.loadVk('mvrf_reg'), X.regPublicSignals({ E: cfg.electionId, c: tg.c, U: tg.U, ct: tg.ct, PK: cfg.ra.PK }), tg.proof))) return { ok: false, reason: 'invalid_registration_proof' };
    return { ok: true };
  }
  publicConfig() { return { ra: { PK: this.dkg.PK, t: this.t, m: this.m, publicShares: this.dkg.publicShares }, raSignPubs: Object.fromEntries(this.signKeys.map((k, i) => ['RA' + (i + 1), g.bytesToHex(ed25519.getPublicKey(g.hexToBytes(k)))])) }; }
  exportSecrets() { return { m: this.m, t: this.t, dkg: { ...this.dkg, shares: Object.fromEntries(Object.entries(this.dkg.shares).map(([j, s]) => [j, s.toString()])) }, signKeys: this.signKeys, crl: this.crl }; }
  static fromSecrets(E, s) { const ra = new RevocationAuthorities({ E, m: s.m, t: s.t, dkg: { ...s.dkg, shares: Object.fromEntries(Object.entries(s.dkg.shares).map(([j, v]) => [j, BigInt(v)])) }, signKeys: s.signKeys }); ra.crl = s.crl || []; return ra; }
  // Accept a POL-signed request into the CRL (RA checks the signature; policy judgement is out of scope).
  append(req, polPub) {
    const msg = SM.reqMessage(this.E, req);
    if (!ed25519.verify(g.hexToBytes(req.sig), new TextEncoder().encode(msg), g.hexToBytes(polPub))) throw new Error('bad POL signature');
    if (req.serial !== this.crl.length + 1) throw new Error('CRL serial out of order');
    this.crl.push(req); return this.crl.length;
  }
  // Members' decryption shares for one escrow. `members` lets tests model offline or malicious members.
  shares(index, U, members = null) {
    if (!this.crl.some((r) => r.index === index)) throw new Error('no CRL request for this index');
    this.decrypted.add(index);
    const ids = members || Array.from({ length: this.m }, (_, i) => i + 1);
    return ids.map((j) => X.decShare(j, this.dkg.shares[j], this.dkg.publicShares[j], U, X.raCtx(this.E, index)));
  }
  head(size = this.crl.length) {
    const rootHex = SM.crlRoot(this.crl.slice(0, size).map((r) => SM.reqMessage(this.E, r))); const h = { size, rootHex };
    const msg = new TextEncoder().encode(SM.crlMessage(this.E, h));
    return { ...h, sigs: this.signKeys.map((k, i) => ({ id: 'RA' + (i + 1), sig: g.bytesToHex(ed25519.sign(msg, g.hexToBytes(k))) })) };
  }
}
module.exports = { RevocationAuthorities };
