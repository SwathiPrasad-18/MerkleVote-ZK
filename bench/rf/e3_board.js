'use strict';
// E3: per-entry validation cost on a board replica / auditor (same function), registration verification, RA work,
// full audit replay; plus B0 epoch-publication cost with real Poseidon hashing (depth 14, 16,384 credentials).
const { now, env, write } = require('./common');
const { Election } = require('../../src/election'); const { RFVoter } = require('../../src/rf/voter'); const { Voter } = require('../../src/client');
const SM = require('../../src/statemachine'); const ZK = require('../../src/zk'); const M = require('../../src/merkle');
const { Registry, newCommittee } = require('../../src/registry'); const { auditIssuance } = require('../../src/rf/issuance_audit');
const N = Number(process.env.N || 30);
const t = async (fn) => { const a = now(); const r = await fn(); return [+(now() - a).toFixed(3), r]; };
(async () => {
  const R = { env: env({ N }) };
  // ---------- ESC (MerkleVote-RF), depth 10
  { const e = await Election.create({ candidates: ['A', 'B', 'C'], depth: 10, mode: 'escrow' }); const vs = []; const regVerify = [];
    for (let i = 0; i < N; i++) { const v = await RFVoter.create(); const r = await v.registration(e.cfg);
      const [ms, res] = await t(() => e.registerEscrow({ regNo: 'R' + i, bioTag: 'T' + i, commitment: r.commitment, escrow: r.escrow, proof: r.proof })); regVerify.push(ms); v.setIndex(res.index); vs.push(v); }
    const { checkpoint } = e.registry.advanceEpoch(); vs.forEach((v) => v.sync({ checkpoint, config: e.cfg, leaves: e.registry.publicLeaves() }));
    const s = SM.initState(); const log = []; const val = { checkpoint: [], ballot: [], revoke: [], close: [] }; const raShares = [];
    const push = async (entry, kind) => { const [ms, v] = await t(() => SM.validate(e.cfg, e.vk, s, entry)); if (!v.ok) throw new Error(kind + ' ' + v.reason); val[kind].push(ms); SM.apply(s, entry); log.push(entry); };
    await push(SM.checkpointEntry(e.cfg.electionId, checkpoint, []), 'checkpoint');
    for (let i = 0; i < N; i++) await push(SM.ballotEntry(await vs[i].vote(i % 3)), 'ballot');
    for (let k = 1; k < N; k++) { const prev = e.registry.latest(); const { checkpoint: c } = e.registry.advanceEpoch(); await push(SM.checkpointEntry(e.cfg.electionId, c, e.registry.consistency(prev.logSize)), 'checkpoint'); }
    for (let i = 0; i < N; i++) { const a = now(); const entry = (await e.revoke('R' + i, 'bench', { submit: false })).entry; raShares.push(+(now() - a).toFixed(3)); await push(entry, 'revoke'); }
    await push(SM.closeEntry(e.cfg.electionId, e.ra.head()), 'close');
    const [auditMs] = await t(async () => { const s2 = SM.initState(); for (const x of log) { const v = await SM.validate(e.cfg, e.vk, s2, x); if (!v.ok) throw new Error('audit'); SM.apply(s2, x); } });
    const [issuanceAuditMs, ia] = await t(() => auditIssuance({ cfg: e.cfg, issuance: e.registry.publicIssuance(), checkpoints: log.filter((x) => x.type === 'checkpoint').map((x) => x.ckpt) }));
    if (!ia.ok) throw new Error('issuance audit ' + ia.reason);
    const sz = (k) => JSON.stringify(log.find((x) => x.type === k)).length;
    R.ESC = { depth: 10, validateMs: val, registrationVerifyMs: regVerify, revokePreparationMs: raShares, raNote: 'revocation preparation = RA target check (certified record inclusion + REG proof verification, G3 fix) + POL signature + CRL append + 5 RA DLEQ shares + recovery (in-process)', audit: { entries: log.length, totalMs: auditMs }, issuanceAudit: { records: N, totalMs: issuanceAuditMs, perRecordMs: +(issuanceAuditMs / N).toFixed(3), note: 'G1/G2 fix: tree-root recomputation per checkpoint + one REG proof verification per record' }, entryBytes: { checkpoint: sz('checkpoint'), ballot: sz('ballot'), revoke: sz('revoke'), close: sz('close') } };
    console.log('ESC done'); }
  // ---------- B0 (MerkleVote-ZK), depth 10: ballot validation on the same state machine
  { const e = await Election.create({ candidates: ['A', 'B', 'C'], depth: 10 }); const vs = [];
    for (let i = 0; i < N; i++) { const v = await Voter.create(); v.setIndex(e.registry.register({ regNo: 'R' + i, bioTag: 'T' + i, commitment: v.commitment }).index); vs.push(v); }
    const { checkpoint } = e.registry.advanceEpoch(); const view = e.publicView(); vs.forEach((v) => v.sync(view));
    const s = SM.initState(); const val = { checkpoint: [], ballot: [] };
    const push = async (entry, kind) => { const [ms, v] = await t(() => SM.validate(e.cfg, e.vk, s, entry)); if (!v.ok) throw new Error(kind + ' ' + v.reason); val[kind].push(ms); SM.apply(s, entry); };
    await push(SM.checkpointEntry(e.cfg.electionId, checkpoint, []), 'checkpoint');
    for (let i = 0; i < N; i++) await push(SM.ballotEntry(await vs[i].vote(i % 3)), 'ballot');
    R.B0 = { depth: 10, validateMs: val }; console.log('B0 done'); }
  // ---------- B0 epoch publication with revocation (registry side), depth 14 fully enrolled, 1% revoked per epoch
  { await M.ready(); const d = 14, n = 2 ** d; const reg = new Registry({ depth: d, E: 1n, P: 2n, committee: newCommittee(3), quorum: 2 });
    for (let i = 0; i < n; i++) reg.register({ regNo: 'r' + i, bioTag: 't' + i, commitment: String(M.commit(BigInt(i + 1), 5n)) });
    const [firstMs] = await t(() => reg.advanceEpoch()); const epochs = []; let next = 0; const k = Math.round(n * 0.01);
    for (let j = 0; j < Math.min(N, 10); j++) { for (let x = 0; x < k; x++) reg.revoke('r' + (next++)); const [ms, r] = await t(() => reg.advanceEpoch()); epochs.push({ ms, deltaNodes: r.delta.length }); }
    R.B0_epochPublication = { depth: d, enrolled: n, firstEpochMs: firstMs, revokedPerEpoch: k, epochs, note: 'ESC needs no tree update for revocation; issuance cost is the same in both designs' }; console.log('B0 epochs done'); }
  write('E3_board.json', R); await ZK.shutdown(); process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
