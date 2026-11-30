'use strict';
// PASS iff the scenario completed, honest validators agree, the chain log equals the app log, the public audit passes,
// the audited root equals the AppHash, and (when the scenario fixes them) the decrypted counts equal the expected ones.
const f = process.argv[2]; const R = JSON.parse(require('fs').readFileSync(f, 'utf8')); const x = R.final || {};
const checks = { completed: R.status === 'completed', agreement: !!x.agreement, chainLogEqualsAppLog: !!x.chainLogEqualsAppLog, auditOk: !!x.auditOk, rootMatchesAppHash: !!x.rootMatchesAppHash,
  countsAsExpected: !x.expectedCounts || JSON.stringify(x.counts) === JSON.stringify(x.expectedCounts) };
const ok = Object.values(checks).every(Boolean); console.log(JSON.stringify({ file: f, ok, checks, counts: x.counts, expected: x.expectedCounts })); process.exit(ok ? 0 : 1);
