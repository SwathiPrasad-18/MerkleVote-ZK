'use strict';
// CometBFT access for the MerkleVote-RF deployment: an RPC client with fail-over, and the chain-anchored public audit.
//
// chainEntries() trusts only (chain_id, genesis validators):
//   1. take the latest header T and verify its commit (> 2/3 of the trusted voting power, lightclient.verifyCommit);
//   2. walk back: hash(header_h) must equal header_{h+1}.last_block_id.hash, so every earlier header is authentic;
//   3. for every block h < T: txs must hash to header_h.data_hash and block_results(h) to header_{h+1}.last_results_hash;
//   4. the ballot log is the code-0 txs in order; its RFC 6962 root must equal header_{h+1}.app_hash after the
//      last block that changed it. That root is the anchor the auditor and every trustee replay against.
// The same function serves the coordinator, trustees and the independent auditor CLI (deploy/audit-cli.js).
const http = require('http'); const https = require('https');
const LC = require('../bft/lightclient'); const LOG = require('../src/log'); const g = require('../src/crypto/group');

class Chain {
  constructor(urls, { timeoutMs = 40000 } = {}) { this.urls = urls; this.timeoutMs = timeoutMs; this.next = 0; }
  _post(url, method, params, timeoutMs) {
    return new Promise((resolve) => {
      const u = new URL(url); const mod = u.protocol === 'https:' ? https : http; const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
      const req = mod.request({ host: u.hostname, port: u.port, path: u.pathname || '/', method: 'POST', headers: { 'content-type': 'application/json' }, timeout: timeoutMs, rejectUnauthorized: false }, (res) => {
        let d = ''; res.on('data', (c) => (d += c)); res.on('end', () => { try { resolve(JSON.parse(d)); } catch (e) { resolve({ error: { message: 'bad json from ' + url } }); } });
      });
      req.on('error', (e) => resolve({ error: { message: e.message } })); req.on('timeout', () => { req.destroy(); resolve({ error: { message: 'timeout' } }); }); req.end(body);
    });
  }
  // Try each node in turn (fail-over). Returns the JSON-RPC result or throws.
  async call(method, params = {}, timeoutMs = this.timeoutMs) {
    let last = null;
    for (let k = 0; k < this.urls.length; k++) {
      const url = this.urls[(this.next + k) % this.urls.length]; const r = await this._post(url, method, params, timeoutMs);
      if (r && r.result !== undefined) { this.next = (this.next + k) % this.urls.length; return r.result; }
      last = r && r.error ? r.error : { message: 'no result' };
    }
    const e = new Error(`chain ${method}: ${last && (last.data || last.message)}`); e.chain = last; throw e;
  }
  async submit(entry) {
    const txB64 = Buffer.from(JSON.stringify(entry)).toString('base64');
    const r = await this.call('broadcast_tx_commit', { tx: txB64 });
    const ct = r.check_tx || {}, tr = r.tx_result || r.deliver_tx || {};
    if (ct.code) return { ok: false, stage: 'check', code: ct.code, reason: ct.log || 'rejected', txB64 };
    if (tr.code) return { ok: false, stage: 'deliver', code: tr.code, reason: tr.log || 'rejected', height: Number(r.height), txB64 };
    return { ok: true, height: Number(r.height), hash: r.hash, txB64 };
  }
  async height() { const s = await this.call('status', {}, 10000); return Number(s.sync_info.latest_block_height); }
  async trust() { const gr = await this.call('genesis', {}, 10000); return { chainId: gr.genesis.chain_id, validators: gr.genesis.validators }; }
  fetcher() { return (m, p) => this.call(m, p).catch(() => null); }
}

const entryLeaf = (e) => LOG.leafH(Buffer.from(g.canon(e)));
const rootOf = (entries) => { const l = entries.map(entryLeaf); return Buffer.from(l.length ? LOG.MTH(l, 0, l.length) : LOG.sha(Buffer.alloc(0))).toString('hex'); };

// Reads and authenticates the whole ballot log. `fetch` is untrusted; `trust` = { chainId, validators } (pin it!).
async function chainEntries(trust, fetch, { onProgress = () => {} } = {}) {
  const st = await fetch('status', {}); if (!st) return { ok: false, reason: 'node_unreachable' };
  const T = Number(st.sync_info.latest_block_height); if (T < 2) return { ok: false, reason: 'chain_too_short' };
  const top = await fetch('commit', { height: String(T) }); if (!top) return { ok: false, reason: 'no_commit_at_top' };
  const v = LC.verifyCommit(trust, top.signed_header); if (!v.ok) return { ok: false, reason: 'top_' + v.reason };
  const headers = { [T]: top.signed_header.header };
  for (let h = T - 1; h >= 1; h--) {                               // hash-linked walk back from the signed header
    const b = await fetch('block', { height: String(h) }); if (!b) return { ok: false, reason: `missing_block_${h}` };
    const hdr = b.block.header; if (LC.toHex(LC.headerHash(hdr)) !== headers[h + 1].last_block_id.hash.toUpperCase()) return { ok: false, reason: `header_link_mismatch_${h}` };
    headers[h] = hdr; headers[h].__txs = b.block.data.txs || [];
    if ((T - h) % 50 === 0) onProgress({ phase: 'headers', at: h, of: T });
  }
  // The app's AppHash is '' before the first accepted entry, then the RFC 6962 root (app.js rootHex()).
  const entries = []; const meta = []; let anchorHeight = 1; let root = '';
  for (let h = 1; h < T; h++) {
    const txs = headers[h].__txs; if (LC.toHex(LC.dataHash(txs)) !== headers[h].data_hash.toUpperCase()) return { ok: false, reason: `data_hash_mismatch_${h}` };
    if (txs.length) {
      const br = await fetch('block_results', { height: String(h) }); const rs = (br && br.txs_results) || [];
      if (rs.length !== txs.length || LC.toHex(LC.resultsHash(rs)) !== headers[h + 1].last_results_hash.toUpperCase()) return { ok: false, reason: `results_hash_mismatch_${h}` };
      const before = entries.length;
      txs.forEach((t, i) => { if ((rs[i].code || 0) === 0) { let e; try { e = JSON.parse(Buffer.from(t, 'base64').toString('utf8')); } catch (x) { e = null; } entries.push(e); meta.push({ height: h, index: i }); } });
      if (entries.length !== before) { root = rootOf(entries); anchorHeight = h + 1; }
    }
    if (headers[h + 1].app_hash.toLowerCase() !== root) return { ok: false, reason: `app_hash_mismatch_after_${h}` };
    if (h % 50 === 0) onProgress({ phase: 'blocks', at: h, of: T });
  }
  return { ok: true, entries, meta, rootHex: root, anchorHeight, topHeight: T, signers: v.signers };
}
module.exports = { Chain, chainEntries, rootOf, entryLeaf };
