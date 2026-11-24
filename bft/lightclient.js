'use strict';
// Light-client ballot receipts for MerkleVote-RF on CometBFT 0.38.
//
// A voter trusts only (chain_id, genesis validator set). Every byte it uses comes from ONE untrusted RPC endpoint,
// typically the node it submitted to. A receipt for tx at height h is accepted only if:
//   1. header_h hashes to the block_id that more than 2/3 of the trusted voting power precommitted (Ed25519 over
//      CanonicalVote sign bytes), and header_h.validators_hash equals the trusted set's hash;
//   2. the block's txs hash to header_h.data_hash and contain the voter's tx;
//   3. header_{h+1} is committed in the same way and points to header_h via last_block_id;
//   4. block_results(h) hash to header_{h+1}.last_results_hash.
// The code of the tx in those results is then authentic: honest validators sign header_{h+1} only if their own
// application produced the same results. code === 0 means "accepted into the ballot log".
// Encodings follow cometbft v0.38.17: types/block.go (Header.Hash), types/vote.go (VoteSignBytes),
// types/canonical.go, types/tx.go (Txs.Hash), types/results.go (deterministic ExecTxResult), crypto/merkle (RFC 6962).
const crypto = require('crypto'); const { ed25519 } = require('@noble/curves/ed25519');

// ---------------------------------------------------------------- protobuf (just enough)
const varint = (n) => { n = BigInt(n); if (n < 0n) n += 1n << 64n; const o = []; do { let b = Number(n & 0x7fn); n >>= 7n; if (n) b |= 0x80; o.push(b); } while (n); return Buffer.from(o); };
const key = (f, wt) => varint((f << 3) | wt);
const fVarint = (f, v) => (BigInt(v) === 0n ? Buffer.alloc(0) : Buffer.concat([key(f, 0), varint(v)]));
const fBytes = (f, b, always = false) => (!always && b.length === 0 ? Buffer.alloc(0) : Buffer.concat([key(f, 2), varint(b.length), b]));
const fMsg = (f, b) => fBytes(f, b, true);                       // gogoproto non-nullable message: always emitted
const fSfixed64 = (f, v) => { if (BigInt(v) === 0n) return Buffer.alloc(0); const b = Buffer.alloc(8); b.writeBigInt64LE(BigInt(v)); return Buffer.concat([key(f, 1), b]); };
const hex = (s) => Buffer.from(s || '', 'hex');
function timestamp(rfc3339) {                                      // RFC3339Nano -> google.protobuf.Timestamp, ns exact
  const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/.exec(rfc3339); if (!m) throw new Error('bad time ' + rfc3339);
  const secs = BigInt(Date.parse(m[1] + 'Z') / 1000); const nanos = Number((m[2] || '').padEnd(9, '0') || 0);
  return Buffer.concat([fVarint(1, secs), fVarint(2, nanos)]);
}
// ---------------------------------------------------------------- RFC 6962 tree (crypto/merkle)
const sha = (...b) => crypto.createHash('sha256').update(Buffer.concat(b)).digest();
function mroot(items) {
  if (items.length === 0) return sha(Buffer.alloc(0));
  if (items.length === 1) return sha(Buffer.from([0]), items[0]);
  let k = 1; while (k * 2 < items.length) k *= 2;
  return sha(Buffer.from([1]), mroot(items.slice(0, k)), mroot(items.slice(k)));
}
// ---------------------------------------------------------------- hashes
const blockId = (b) => Buffer.concat([fBytes(1, hex(b.hash)), fMsg(2, Buffer.concat([fVarint(1, b.parts.total), fBytes(2, hex(b.parts.hash))]))]);
function headerHash(h) {
  const bv = (s) => fBytes(1, hex(s));                             // gogotypes.BytesValue
  return mroot([
    Buffer.concat([fVarint(1, h.version.block), fVarint(2, h.version.app || 0)]),
    fBytes(1, Buffer.from(h.chain_id)), fVarint(1, h.height), timestamp(h.time), blockId(h.last_block_id),
    bv(h.last_commit_hash), bv(h.data_hash), bv(h.validators_hash), bv(h.next_validators_hash), bv(h.consensus_hash),
    bv(h.app_hash), bv(h.last_results_hash), bv(h.evidence_hash), bv(h.proposer_address),
  ]);
}
function validatorSetHash(vals) {                                  // sorted by power desc, then address asc
  const s = [...vals].sort((a, b) => (BigInt(b.power) > BigInt(a.power) ? 1 : BigInt(b.power) < BigInt(a.power) ? -1 : a.address.localeCompare(b.address)));
  return mroot(s.map((v) => Buffer.concat([fMsg(1, fBytes(1, Buffer.from(v.pub_key.value, 'base64'))), fVarint(2, v.power)])));
}
function voteSignBytes(chainId, commit, sig) {                     // CanonicalVote, length-delimited
  const cbid = Buffer.concat([fBytes(1, hex(commit.block_id.hash)), fMsg(2, Buffer.concat([fVarint(1, commit.block_id.parts.total), fBytes(2, hex(commit.block_id.parts.hash))]))]);
  const body = Buffer.concat([fVarint(1, 2), fSfixed64(2, commit.height), fSfixed64(3, commit.round), fMsg(4, cbid), fMsg(5, timestamp(sig.timestamp)), fBytes(6, Buffer.from(chainId))]);
  return Buffer.concat([varint(body.length), body]);
}
const resultsHash = (rs) => mroot(rs.map((r) => Buffer.concat([fVarint(1, r.code || 0), fBytes(2, Buffer.from(r.data || '', 'base64')), fVarint(5, r.gas_wanted || 0), fVarint(6, r.gas_used || 0)])));
const dataHash = (txsB64) => mroot(txsB64.map((t) => sha(Buffer.from(t, 'base64'))));

// ---------------------------------------------------------------- verification
function verifyCommit(trust, sh) {
  const h = sh.header, c = sh.commit; const hh = headerHash(h);
  if (h.chain_id !== trust.chainId) return { ok: false, reason: 'wrong_chain' };
  if (!hh.equals(hex(c.block_id.hash))) return { ok: false, reason: 'header_hash_mismatch' };
  if (String(c.height) !== String(h.height)) return { ok: false, reason: 'commit_height_mismatch' };
  if (!validatorSetHash(trust.validators).equals(hex(h.validators_hash))) return { ok: false, reason: 'unknown_validator_set' };
  const byAddr = new Map(trust.validators.map((v) => [v.address.toUpperCase(), v])); const total = trust.validators.reduce((s, v) => s + BigInt(v.power), 0n);
  let power = 0n; const seen = new Set();
  for (const s of c.signatures) {
    if (s.block_id_flag !== 2) continue; const v = byAddr.get((s.validator_address || '').toUpperCase()); if (!v || seen.has(v.address)) continue;
    if (ed25519.verify(Buffer.from(s.signature, 'base64'), voteSignBytes(trust.chainId, c, s), Buffer.from(v.pub_key.value, 'base64'))) { power += BigInt(v.power); seen.add(v.address); }
  }
  if (power * 3n <= total * 2n) return { ok: false, reason: 'insufficient_commit_power', power: String(power), total: String(total) };
  return { ok: true, hash: hh.toString('hex').toUpperCase(), signers: seen.size };
}
// fetch(method, params) -> JSON-RPC result object from an UNTRUSTED node.
async function verifyReceipt(trust, fetch, txB64, height) {
  const h = Number(height); const c1 = await fetch('commit', { height: String(h) }); const c2 = await fetch('commit', { height: String(h + 1) });
  if (!c1 || !c2) return { ok: false, reason: 'no_commit_available' };
  const v1 = verifyCommit(trust, c1.signed_header); if (!v1.ok) return { ok: false, reason: 'h:' + v1.reason };
  const v2 = verifyCommit(trust, c2.signed_header); if (!v2.ok) return { ok: false, reason: 'h+1:' + v2.reason };
  if (c2.signed_header.header.last_block_id.hash.toUpperCase() !== v1.hash) return { ok: false, reason: 'chain_link_mismatch' };
  const blk = await fetch('block', { height: String(h) }); const txs = (blk && blk.block.data.txs) || [];
  if (!dataHash(txs).equals(hex(c1.signed_header.header.data_hash))) return { ok: false, reason: 'data_hash_mismatch' };
  const idx = txs.indexOf(txB64); if (idx < 0) return { ok: false, reason: 'tx_not_in_block' };
  const br = await fetch('block_results', { height: String(h) }); const rs = (br && br.txs_results) || [];
  if (rs.length !== txs.length || !resultsHash(rs).equals(hex(c2.signed_header.header.last_results_hash))) return { ok: false, reason: 'results_hash_mismatch' };
  const code = rs[idx].code || 0;
  return { ok: true, height: h, index: idx, code, accepted: code === 0, log: rs[idx].log || '', blockHash: v1.hash, appHashAfter: c2.signed_header.header.app_hash, signers: [v1.signers, v2.signers] };
}
// Find the height of a tx without trusting the node: scan committed blocks (each is verified by verifyReceipt).
async function findAndVerify(trust, fetch, txB64, fromH, toH) {
  for (let h = fromH; h <= toH; h++) { const b = await fetch('block', { height: String(h) }); if (b && (b.block.data.txs || []).includes(txB64)) return verifyReceipt(trust, fetch, txB64, h); }
  return { ok: false, reason: 'tx_not_found' };
}
module.exports = { verifyReceipt, findAndVerify, verifyCommit, headerHash, validatorSetHash, voteSignBytes, resultsHash, dataHash, mroot };
