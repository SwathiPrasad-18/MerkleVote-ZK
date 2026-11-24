'use strict';
// Builds an escrow-mode election and pre-generates the log entries clients will submit (proofs are computed here,
// before the network starts, so consensus measurements do not include client proving time).
const fs = require('fs'); const path = require('path');
const SRC = path.join(__dirname, '..', 'src');
const { Election } = require(path.join(SRC, 'election')); const { RFVoter } = require(path.join(SRC, 'rf', 'voter')); const SM = require(path.join(SRC, 'statemachine'));
async function build({ voters, candidates = ['A', 'B', 'C'], dir }) {
  const e = await Election.create({ candidates, depth: 10, mode: 'escrow' }); const vs = [];
  for (let i = 0; i < voters; i++) {
    const v = await RFVoter.create(); const r = await v.registration(e.cfg);
    v.setIndex((await e.registerEscrow({ regNo: 'R' + i, bioTag: 'T' + i, commitment: r.commitment, escrow: r.escrow, proof: r.proof })).index); vs.push(v);
  }
  const { checkpoint } = e.registry.advanceEpoch();
  const ckptEntry = SM.checkpointEntry(e.cfg.electionId, checkpoint, []);
  vs.forEach((v) => v.sync({ checkpoint, config: e.cfg, leaves: e.registry.publicLeaves() }));
  fs.mkdirSync(dir, { recursive: true }); const electionFile = path.join(dir, 'public-election.json');
  fs.writeFileSync(electionFile, JSON.stringify({ config: e.cfg, vk: e.vk }));
  return { e, vs, ckptEntry, electionFile, ballot: async (i, c) => SM.ballotEntry(await vs[i].vote(c)),
    revokeEntry: async (i, reason = 'test') => (await e.revoke('R' + i, reason, { submit: false })).entry,
    closeEntry: () => SM.closeEntry(e.cfg.electionId, e.ra.head()) };
}
module.exports = { build };
