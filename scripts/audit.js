#!/usr/bin/env node
'use strict';
// Independent public audit. Needs ONLY the exported audit package (GET /api/export) - no server state, no secrets.
//   node scripts/audit.js mvzk-audit-package.json
const fs = require('fs'); const { Election } = require('../src/election'); const M = require('../src/merkle'); const ZK = require('../src/zk');
(async () => {
  const f = process.argv[2]; if (!f) { console.error('usage: audit.js <audit-package.json>'); process.exit(2); }
  const p = JSON.parse(fs.readFileSync(f, 'utf8')); await M.ready();
  if (!p.cert || !p.tally) { console.error('package has no certified log / tally yet'); process.exit(2); }
  const t0 = Date.now(); const r = await Election.verifyPublic({ cfg: p.config, vk: p.vk, replicaPubs: p.replicaPubs, quorum: p.quorum, checkpoints: p.checkpoints, cert: p.cert, entries: p.entries, tally: p.tally });
  if (r.ok) { console.log(`AUDIT PASSED in ${Date.now() - t0} ms`); console.log(p.config.candidates.map((c, i) => `  ${c}: ${r.counts[i]}`).join('\n')); console.log(`  ballots counted: ${r.accepted}, rejected: ${r.rejected.length}`); }
  else console.log('AUDIT FAILED:', r.reason);
  await ZK.shutdown(); process.exit(r.ok ? 0 : 1);
})();
