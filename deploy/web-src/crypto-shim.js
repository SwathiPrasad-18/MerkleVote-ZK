'use strict';
// Browser stand-in for the few Node `crypto` calls the client code makes (randomBytes, sha256/sha512 createHash).
const { sha256 } = require('@noble/hashes/sha256'); const { sha512 } = require('@noble/hashes/sha512');
class Bytes extends Uint8Array { toString(enc) { return enc === 'hex' ? Array.from(this, (b) => b.toString(16).padStart(2, '0')).join('') : super.toString(); } }
const wrap = (u) => { const b = new Bytes(u.length); b.set(u); return b; };
exports.randomBytes = (n) => { const u = new Uint8Array(n); globalThis.crypto.getRandomValues(u); return wrap(u); };
exports.createHash = (alg) => {
  const H = alg === 'sha512' ? sha512 : alg === 'sha256' ? sha256 : null; if (!H) throw new Error('unsupported hash ' + alg);
  const parts = [];
  const o = { update(d) { parts.push(typeof d === 'string' ? new TextEncoder().encode(d) : new Uint8Array(d)); return o; },
    digest(enc) { const n = parts.reduce((s, p) => s + p.length, 0); const all = new Uint8Array(n); let k = 0; for (const p of parts) { all.set(p, k); k += p.length; } const out = wrap(H(all)); return enc === 'hex' ? out.toString('hex') : out; } };
  return o;
};
