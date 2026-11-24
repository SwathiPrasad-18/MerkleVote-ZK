'use strict';
// Revocation authorities (in-process model of m members, threshold t). Each member holds a BabyJubJub key share
// (for escrow decryption) and an Ed25519 key (for signing CRL heads). The CRL is an RFC 6962 log of POL-signed requests.
const { ed25519 } = require('@noble/curves/ed25519'); const g = require('../crypto/group');
const X = require('./escrow'); const SM = require('../statemachine');
class RevocationAuthorities {
  constructor({ E, m = 5, t = 3, dkg = null, signKeys = null }) {
    this.E = String(E); this.m = m; this.t = t; this.dkg = dkg || X.runRaDkg(m, t, 'ra|' + E);
    this.signKeys = signKeys || Array.from({ length: m }, () => g.bytesToHex(ed25519.utils.randomPrivateKey()));
    this.crl = []; // request objects in serial order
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
