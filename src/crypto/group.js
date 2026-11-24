'use strict';
// Prime-order group (ristretto255) helpers. Isomorphic: works in Node and in the browser bundle.
const { RistrettoPoint } = require('@noble/curves/ed25519');
const { sha512 } = require('@noble/hashes/sha512');
const { sha256 } = require('@noble/hashes/sha256');
const { randomBytes, bytesToHex, hexToBytes, utf8ToBytes } = require('@noble/hashes/utils');

const L = 7237005577332262213973186563042994240857116359379907606001950938285454250989n; // group order
const G = RistrettoPoint.BASE;
const O = RistrettoPoint.ZERO;

const mod = (a, m = L) => ((a % m) + m) % m;
const mul = (P, k) => { k = mod(k); return k === 0n ? O : P.multiply(k); };
const add = (P, Q) => P.add(Q);
const sub = (P, Q) => P.subtract(Q);
const bytesToBig = (b) => BigInt('0x' + bytesToHex(b));
const randScalar = () => { for (;;) { const k = mod(bytesToBig(randomBytes(64))); if (k !== 0n) return k; } };

function pow(b, e, m = L) { let r = 1n; b = mod(b, m); while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; }
const inv = (a) => pow(a, L - 2n);

// Length-prefixed, domain-separated hash to scalar.
function hashToScalar(domain, ...parts) {
  const chunks = [utf8ToBytes('MVZK/' + domain)];
  for (const p of parts) {
    const b = typeof p === 'string' ? utf8ToBytes(p) : (p instanceof Uint8Array ? p : utf8ToBytes(String(p)));
    const len = new Uint8Array(4); new DataView(len.buffer).setUint32(0, b.length);
    chunks.push(len, b);
  }
  const all = new Uint8Array(chunks.reduce((s, c) => s + c.length, 0)); let o = 0;
  for (const c of chunks) { all.set(c, o); o += c.length; }
  return mod(bytesToBig(sha512(all)));
}
const enc = (P) => P.toHex();
const dec = (h) => RistrettoPoint.fromHex(h);
const sc2hex = (k) => mod(k).toString(16).padStart(64, '0');
const hex2sc = (h) => { const k = BigInt('0x' + h); if (k >= L) throw new Error('non-canonical scalar'); return k; };

// Fr (BN254 scalar field) reduction of a SHA-256 digest, used to feed hashes into the circuit.
const FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const sha256Hex = (data) => bytesToHex(sha256(typeof data === 'string' ? utf8ToBytes(data) : data));
const toFr = (hexOrBytes) => BigInt('0x' + (typeof hexOrBytes === 'string' ? hexOrBytes : bytesToHex(hexOrBytes))) % FR;

// Canonical JSON (sorted keys, BigInt as decimal strings) so that every party hashes identical bytes.
function canon(x) {
  if (x === null || typeof x !== 'object') return typeof x === 'bigint' ? JSON.stringify(x.toString()) : JSON.stringify(x);
  if (Array.isArray(x)) return '[' + x.map(canon).join(',') + ']';
  return '{' + Object.keys(x).sort().map(k => JSON.stringify(k) + ':' + canon(x[k])).join(',') + '}';
}
module.exports = { L, FR, G, O, mod, mul, add, sub, pow, inv, randScalar, hashToScalar, enc, dec, sc2hex, hex2sc, sha256Hex, toFr, canon, bytesToHex, hexToBytes, utf8ToBytes, randomBytes, sha256 };
