#!/usr/bin/env node
'use strict';
// Headless demo of the whole protocol with timing. node scripts/demo.js [voters=12] [revoked=2]
const { Election } = require('../src/election'); const { Voter } = require('../src/client'); const ZK = require('../src/zk');
(async () => {
  const nV = Number(process.argv[2] || 12), nRev = Number(process.argv[3] || 2); const log = (...a) => console.log(...a);
  const e = await Election.create({ name: 'Demo', candidates: ['Alice', 'Bob', 'Carol'], depth: 10 }); log(`election ${e.cfg.name}: DKG ${e.cfg.t}-of-${e.cfg.n}, board ${e.cluster.n} replicas (f=${e.cluster.f}), depth ${e.cfg.depth}`);
  const vs = []; for (let i = 0; i < nV; i++) { const v = await Voter.create(); v.setIndex(e.registry.register({ regNo: 'S' + i, bioTag: 'T' + i, commitment: v.commitment }).index); vs.push(v); }
  e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView())); log(`${nV} voters enrolled, epoch 1 certified`);
  for (let i = 0; i < nRev; i++) e.registry.revoke('S' + i); const { delta } = e.openOrAdvance(); log(`${nRev} revoked -> epoch 2, delta ${delta.length} nodes`);
  const truth = [0, 0, 0]; let ok = 0, refused = 0;
  for (let i = 0; i < nV; i++) { const v = vs[i]; if (!v.sync(e.publicView())) { refused++; continue; } const c = i % 3; const r = await e.cluster.submit(await v.vote(c)); if (r.ok) { ok++; truth[c]++; } }
  log(`ballots accepted: ${ok}, revoked voters unable to vote: ${refused}`);
  const cert = await e.close(); const t = await e.finalize(); log('tally  :', e.cfg.candidates.map((c, i) => `${c}=${t.counts[i]}`).join('  '), '| expected', truth.join(','));
  const v = await Election.verifyPublic({ cfg: e.cfg, vk: e.vk, replicaPubs: e.cluster.replicaPubs(), quorum: e.cluster.q, checkpoints: e.registry.checkpoints, cert, entries: e.cluster.entries(), tally: e.tally }); log('public audit:', v.ok ? 'PASSED' : 'FAILED ' + v.reason);
  await ZK.shutdown();
})();
