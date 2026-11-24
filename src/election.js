'use strict';
// Election orchestration: dealer-free DKG, registry, replicated board, trustees, tally and public audit.
const g = require('./crypto/group'); const dkg = require('./crypto/dkg'); const M = require('./merkle'); const ZK = require('./zk');
const { Registry, newCommittee, verifyCheckpoint } = require('./registry'); const { BoardCluster, verifyCert } = require('./board');
const { Trustee, auditBallotLog, combineTally } = require('./trustee'); const LOG = require('./log');
const X = require('./rf/escrow'); const ZR = require('./rf/zkrf'); const { RevocationAuthorities } = require('./rf/ra');
const SM = require('./statemachine'); const { ed25519 } = require('@noble/curves/ed25519');

class Election {
  static async create({ name = 'Election', candidates, depth = 10, trustees = 5, threshold = 3, f = 1, verifyEligibility = true, maxVoters = 100000, secrets = null, mode = 'merkle-epoch', raMembers = 5, raThreshold = 3 }) {
    await M.ready(); await X.ready();
    const electionId = secrets ? secrets.electionId : g.toFr(g.sha256Hex('MVZK-election|' + name + '|' + Date.now() + '|' + g.bytesToHex(g.randomBytes(8)))).toString();
    const d = secrets ? { ...secrets.dkg, shares: Object.fromEntries(Object.entries(secrets.dkg.shares).map(([j, h]) => [j, g.hex2sc(h)])) } : dkg.runDkg(trustees, threshold, 'dkg|' + electionId);
    const committee = secrets ? secrets.committee : newCommittee(3); const quorum = 2;
    let ra = null; let polKey = null; let rfCfg = {};
    if (mode === 'escrow') {
      ra = secrets && secrets.ra ? RevocationAuthorities.fromSecrets(electionId, secrets.ra) : new RevocationAuthorities({ E: electionId, m: raMembers, t: raThreshold });
      polKey = secrets && secrets.polKey ? secrets.polKey : g.bytesToHex(ed25519.utils.randomPrivateKey());
      rfCfg = { ...ra.publicConfig(), polPub: g.bytesToHex(ed25519.getPublicKey(g.hexToBytes(polKey))) };
    }
    // every mode-specific public parameter (RA key, POL key) is inside the manifest digest P
    const base = { name, electionId, candidates, depth, n: trustees, t: threshold, Y: d.Y, publicShares: d.publicShares, committeePubs: Object.fromEntries(committee.map((m) => [m.id, m.pk])), committeeQuorum: quorum, maxVoters, dkgQualified: d.qualified, mode, ...rfCfg };
    const P = g.toFr(g.sha256Hex(g.canon(base))).toString(); const cfg = { ...base, P };
    const vk = mode === 'escrow' ? ZR.loadVk(`mvrf_elig_${depth}`) : ZK.loadVk(depth);
    const e = new Election(); e.cfg = cfg; e.vk = vk; e.dkg = d; e.committee = committee; e.ra = ra; e.polKey = polKey;
    e.regVk = mode === 'escrow' ? ZR.loadVk('mvrf_reg') : null;
    e.registry = new Registry({ depth, E: electionId, P, committee, quorum, mode });
    e.cluster = new BoardCluster({ config: cfg, vk, f, verifyEligibility, keys: secrets ? secrets.replicaKeys : null });
    e.trustees = Array.from({ length: trustees }, (_, i) => new Trustee({ index: i + 1, share: d.shares[i + 1], cfg, vk, replicaPubs: e.cluster.replicaPubs(), quorum: e.cluster.q }));
    e.phase = 'registration'; e.tally = null;
    return e;
  }
  // Dev/demo persistence of key material. In production the trustee shares and committee keys live on separate hosts/HSMs.
  exportSecrets() { return { electionId: this.cfg.electionId, dkg: { Y: this.dkg.Y, n: this.dkg.n, t: this.dkg.t, qualified: this.dkg.qualified, disqualified: this.dkg.disqualified, publicShares: this.dkg.publicShares, shares: Object.fromEntries(Object.entries(this.dkg.shares).map(([j, s]) => [j, g.sc2hex(s)])) }, committee: this.committee, replicaKeys: this.cluster.replicaKeys(), ...(this.ra ? { ra: this.ra.exportSecrets(), polKey: this.polKey } : {}) }; }
  // Registry -> board: publish a certified checkpoint (freeze policy). Returns the delta voters need.
  openOrAdvance() {
    const prev = this.registry.latest(); const { checkpoint, delta } = this.registry.advanceEpoch();
    const r = this.cluster.submitCheckpoint(checkpoint, prev ? this.registry.consistency(prev.logSize) : []);
    if (!r.ok) throw new Error('board rejected checkpoint: ' + r.reason);
    this.phase = 'voting'; return { checkpoint, delta };
  }
  publicView() { return { config: this.cfg, checkpoint: this.registry.latest(), checkpoints: this.registry.checkpoints, leaves: this.registry.publicLeaves(), deltas: this.registry.deltas, phase: this.phase, replicaPubs: this.cluster.replicaPubs(), boardQuorum: this.cluster.q }; }
  // ---- escrow mode (MerkleVote-RF)
  // Registrar side: check the escrow's public validity and the REG proof, then enrol as usual.
  async registerEscrow({ regNo, bioTag, commitment, escrow, proof }) {
    if (this.cfg.mode !== 'escrow') throw new Error('not an escrow-mode election');
    if (!X.checkEscrowPublic(escrow)) throw new Error('invalid escrow');
    const pubs = X.regPublicSignals({ E: this.cfg.electionId, c: commitment, U: escrow.U, ct: escrow.ct, PK: this.cfg.ra.PK });
    if (!(await ZR.verify(this.regVk, pubs, proof))) throw new Error('invalid registration proof');
    return this.registry.register({ regNo, bioTag, commitment, escrow, proof });
  }
  // Revocation: POL signs, RA appends to the CRL and posts decryption shares, the board orders the revoke entry.
  // `opts` lets tests model faulty authorities (members) or a board that never receives the entry (submit: false).
  async revoke(regNo, reason = 'unspecified', opts = {}) {
    if (this.cfg.mode !== 'escrow') { this.registry.revoke(regNo); return { ok: true, deferred: 'next epoch' }; }
    const tg = this.registry.revocationTarget(regNo);
    const chk = await this.ra.checkTarget(this.cfg, tg); if (!chk.ok) return { ok: false, reason: 'ra_refused_' + chk.reason };
    const req = { serial: this.ra.crl.length + 1, index: tg.index, reasonDigest: g.sha256Hex(String(reason)) };
    req.sig = g.bytesToHex(ed25519.sign(new TextEncoder().encode(SM.reqMessage(this.cfg.electionId, req)), g.hexToBytes(this.polKey)));
    this.ra.append(req, this.cfg.polPub);
    const shares = this.ra.shares(tg.index, tg.U, opts.members || null);
    const N = X.recoverNullifier({ shares, publicShares: this.cfg.ra.publicShares, t: this.cfg.ra.t, U: tg.U, ct: tg.ct, E: this.cfg.electionId, c: tg.c, ctx: X.raCtx(this.cfg.electionId, tg.index) });
    const entry = { type: 'revoke', E: String(this.cfg.electionId), index: tg.index, c: tg.c, U: tg.U, ct: tg.ct, pd: tg.pd, logIndex: tg.logIndex, logSize: tg.logSize, inclusion: tg.inclusion, req, shares, N };
    if (opts.submit === false) return { ok: true, entry, pending: true };
    return { ...this.cluster.submitRevoke(entry), N, entry };
  }
  async close() {
    const c = this.cluster.close(this.ra ? this.ra.head() : null); if (!c.ok) throw new Error('close rejected: ' + c.reason); const fin = this.cluster.finalize(); if (!fin.ok) throw new Error('no certificate: ' + fin.reason); this.phase = 'closed'; return fin.cert;
  }
  async finalize({ offline = [], badTrustees = [] } = {}) {
    const cert = this.cluster.certs[this.cluster.certs.length - 1]; if (!cert || !cert.closed) throw new Error('close the election first');
    const entries = this.cluster.entries(); const partials = []; let info = null;
    for (const t of this.trustees) {
      if (offline.includes(t.index)) continue;
      const r = await t.decryptShare({ cert, entries, checkpoints: this.registry.checkpoints, issuance: this.cfg.mode === 'escrow' ? this.registry.publicIssuance() : undefined });
      if (!r.ok) { info = info || r; continue; }
      if (badTrustees.includes(t.index)) r.parts[0].d = g.enc(g.add(g.dec(r.parts[0].d), g.G)); // corrupt partial to test detection
      partials.push(r); info = r;
    }
    if (!partials.length) return { ok: false, reason: info ? info.reason : 'no_trustee_released' };
    const res = combineTally({ cfg: this.cfg, aggregate: partials[0].aggregate, partials, rootHex: cert.rootHex });
    if (!res.ok) return res;
    this.tally = { counts: res.counts, usedTrustees: res.used, accepted: partials[0].accepted, rejected: partials[0].rejected, aggregate: partials[0].aggregate, partials: partials.map((p) => ({ index: p.index, parts: p.parts })), certRoot: cert.rootHex, size: cert.size };
    this.phase = 'tallied'; return { ok: true, ...this.tally };
  }
  // Public verifier: needs only public data (config, checkpoints, certificate, log entries, tally transcript).
  static async verifyPublic({ cfg, vk, replicaPubs, quorum, checkpoints, cert, entries, tally, issuance }) {
    const a = await auditBallotLog({ cfg, vk, cert, entries, replicaPubs, quorum, checkpoints, issuance });
    if (!a.ok) return a;
    if (JSON.stringify(a.aggregate) !== JSON.stringify(tally.aggregate)) return { ok: false, reason: 'aggregate_mismatch' };
    const res = combineTally({ cfg, aggregate: a.aggregate, partials: tally.partials, rootHex: cert.rootHex });
    if (!res.ok) return res;
    if (JSON.stringify(res.counts) !== JSON.stringify(tally.counts)) return { ok: false, reason: 'counts_mismatch' };
    return { ok: true, counts: res.counts, accepted: a.accepted, rejected: a.rejected };
  }
}
module.exports = { Election };
