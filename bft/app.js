'use strict';
// MerkleVote-RF ABCI application: one CometBFT validator's replica. It runs the SAME state machine as tests and
// auditors (src/statemachine.js). Transactions are JSON-encoded log entries (checkpoint | ballot | revoke | close).
// Valid transactions are appended to the replica's ballot log; invalid ones are kept in the block with code != 0
// and never enter the log. AppHash = RFC 6962 root of the ballot log, so validators agree on the log, not only on blocks.
// The application is in-memory: after a restart CometBFT replays every stored block through full validation.
// Usage: node bft/app.js --abci 26658 --status 27000 --election <public-election.json> [--byzantine accept-all]
const http = require('http'); const fs = require('fs'); const path = require('path');
const { serve } = require('./abci');
const SRC = path.join(__dirname, '..', 'src');
const SM = require(path.join(SRC, 'statemachine')); const LOG = require(path.join(SRC, 'log')); const g = require(path.join(SRC, 'crypto', 'group'));
const M = require(path.join(SRC, 'merkle')); const X = require(path.join(SRC, 'rf', 'escrow'));
const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d; };
const CODES = {}; let nextCode = 10; const codeFor = (reason) => (CODES[reason] = CODES[reason] || nextCode++);

(async () => {
  await M.ready(); await X.ready();
  const pubElection = JSON.parse(fs.readFileSync(arg('election'), 'utf8')); const cfg = pubElection.config; const vk = pubElection.vk;
  const byz = arg('byzantine', null);
  const st = { state: SM.initState(), entries: [], leaves: [], height: 0, appHash: '', txLog: [] };
  const rootHex = () => (st.leaves.length ? Buffer.from(LOG.MTH(st.leaves, 0, st.leaves.length)).toString('hex') : '');
  const parse = (b64) => { try { return JSON.parse(Buffer.from(b64, 'base64').toString('utf8')); } catch (e) { return null; } };
  const cryptoCache = new Map();   // per-replica memo of ballot proof checks (see statemachine.validate)
  async function check(e, s, key) { if (byz === 'accept-all') return { ok: true }; return SM.validate(cfg, vk, s, e, { cache: cryptoCache, key }); }
  const handlers = {
    info: async () => ({ data: 'mvrf', version: '0.1', appVersion: 1, lastBlockHeight: st.height, lastBlockAppHash: Buffer.from(st.appHash, 'hex') }),
    initChain: async () => ({}),
    query: async () => ({ code: 0 }),
    checkTx: async (req) => { const e = parse(Buffer.from(req.tx).toString('base64')); if (!e) return { code: 1, log: 'malformed_entry' };
      const v = await check(e, st.state, Buffer.from(req.tx).toString('base64')); return v.ok ? { code: 0 } : { code: codeFor(v.reason), log: v.reason }; },
    prepareProposal: async (req) => { let n = 0; const txs = []; for (const t of req.txs) { n += t.length; if (n > req.maxTxBytes) break; txs.push(t); } return { txs }; },
    processProposal: async () => ({ status: 1 }),
    extendVote: async () => ({}),
    verifyVoteExtension: async () => ({ status: 1 }),
    finalizeBlock: async (req) => {
      const txResults = [];
      for (const t of req.txs) {
        const e = parse(Buffer.from(t).toString('base64')); let r;
        if (!e) r = { code: 1, log: 'malformed_entry' };
        else { const v = await check(e, st.state, Buffer.from(t).toString('base64'));
          if (v.ok) { SM.apply(st.state, e); st.entries.push(e); st.leaves.push(LOG.leafH(Buffer.from(g.canon(e)))); r = { code: 0 }; }
          else r = { code: codeFor(v.reason), log: v.reason }; }
        txResults.push(r); st.txLog.push({ height: Number(req.height), code: r.code, log: r.log || '', type: e && e.type });
      }
      st.height = Number(req.height); st.appHash = rootHex();
      return { txResults, appHash: Buffer.from(st.appHash, 'hex') };
    },
    commit: async () => ({ retainHeight: 0 }),
    listSnapshots: async () => ({}), offerSnapshot: async () => ({ result: 1 }), loadSnapshotChunk: async () => ({}), applySnapshotChunk: async () => ({ result: 1 }),
  };
  await serve(Number(arg('abci', 26658)), handlers);
  http.createServer((req, res) => {
    const out = req.url.startsWith('/entries') ? { entries: st.entries } : { height: st.height, appHash: st.appHash, size: st.entries.length, types: st.entries.map((e) => e.type), used: st.state.used.size, revoked: st.state.revoked.size, closed: !st.state.open, txLog: st.txLog, byzantine: byz };
    res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(out));
  }).listen(Number(arg('status', 27000)), '127.0.0.1');
  console.log(`mvrf app ready abci=${arg('abci', 26658)} status=${arg('status', 27000)} byzantine=${byz}`);
})().catch((e) => { console.error(e); process.exit(1); });
