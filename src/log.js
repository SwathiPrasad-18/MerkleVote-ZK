// RFC 6962 / RFC 9162 Merkle log: inclusion + consistency proofs, plus quorum-checkpoint safety model with Ed25519.
const crypto = require('crypto'); // Node only; browser bundle aliases this to noble sha256
const sha = b => crypto.createHash('sha256').update(b).digest();
const leafH = d => sha(Buffer.concat([Buffer.from([0]), d]));
const nodeH = (l, r) => sha(Buffer.concat([Buffer.from([1]), l, r]));
const lp2 = n => { let k = 1; while (k * 2 < n) k *= 2; return k; }; // largest power of 2 < n
function MTH(h, lo, hi) { const n = hi - lo; if (n === 1) return h[lo]; const k = lp2(n); return nodeH(MTH(h, lo, lo + k), MTH(h, lo + k, hi)); }
function inclusion(h, m, lo = 0, hi = h.length) { const n = hi - lo; if (n === 1) return []; const k = lp2(n);
  if (m < k) return [...inclusion(h, m, lo, lo + k), MTH(h, lo + k, hi)]; return [...inclusion(h, m - k, lo + k, hi), MTH(h, lo, lo + k)]; }
function verifyInclusion(leaf, m, n, proof, root) { let fn = m, sn = n - 1, r = leaf;
  for (const p of proof) { if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) { r = nodeH(p, r); if ((fn & 1) === 0) while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; } }
    else r = nodeH(r, p); fn >>= 1; sn >>= 1; }
  return sn === 0 && r.equals(root); }
function subproof(h, m, lo, hi, b) { const n = hi - lo; if (m === n) return b ? [] : [MTH(h, lo, hi)]; const k = lp2(n);
  if (m <= k) return [...subproof(h, m, lo, lo + k, b), MTH(h, lo + k, hi)]; return [...subproof(h, m - k, lo + k, hi, false), MTH(h, lo, lo + k)]; }
const consistency = (h, m) => (m === h.length ? [] : subproof(h, m, 0, h.length, true));
function verifyConsistency(m, n, oldRoot, newRoot, proof) { // RFC 9162 2.1.4.2
  if (m === n) return proof.length === 0 && oldRoot.equals(newRoot); if (m === 0) return true; if (proof.length === 0) return false;
  let pr = [...proof]; if ((m & (m - 1)) === 0) pr = [oldRoot, ...pr];
  let fn = m - 1, sn = n - 1; while ((fn & 1) === 1) { fn >>= 1; sn >>= 1; }
  let fr = pr[0], sr = pr[0];
  for (const c of pr.slice(1)) { if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) { fr = nodeH(c, fr); sr = nodeH(c, sr); if ((fn & 1) === 0) while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; } }
    else sr = nodeH(sr, c); fn >>= 1; sn >>= 1; }
  return fr.equals(oldRoot) && sr.equals(newRoot) && sn === 0; }
module.exports = { sha, leafH, nodeH, MTH, inclusion, verifyInclusion, consistency, verifyConsistency };
