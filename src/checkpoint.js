'use strict';
// Browser-safe checkpoint helpers (no Node-only imports): message format and certified-checkpoint verification.
const { ed25519 } = require('@noble/curves/ed25519');
const g = require('./crypto/group'); const M = require('./merkle');

const te = (s) => new TextEncoder().encode(s);
const ckptMessage = (c) => `MVZK-CKPT|${c.E}|${c.epoch}|${c.K}|${c.R}|${c.Lhex}|${c.logSize}|${c.P}`;
const logRootFr = (rootHex) => BigInt('0x' + rootHex) % M.FIELD;

// Verify a certified checkpoint: committee signatures (>= quorum distinct signers) and the digest opening.
function verifyCheckpoint(c, committeePubs, quorum, E, Pm, mode = 'merkle-epoch') {
  try {
    if (String(c.E) !== String(E) || String(c.P) !== String(Pm)) return false;
    if (BigInt(c.L) !== logRootFr(c.Lhex)) return false;
    const K = M.digestFor(mode)(BigInt(c.R), BigInt(c.L), BigInt(c.epoch), BigInt(E), BigInt(Pm));
    if (K !== BigInt(c.K)) return false;
    const msg = te(ckptMessage(c)); const seen = new Set();
    for (const s of c.sigs) { const pub = committeePubs[s.signer]; if (!pub || seen.has(s.signer)) continue;
      if (ed25519.verify(g.hexToBytes(s.sig), msg, g.hexToBytes(pub))) seen.add(s.signer); }
    return seen.size >= quorum;
  } catch (e) { return false; }
}

module.exports = { ckptMessage, logRootFr, verifyCheckpoint };
