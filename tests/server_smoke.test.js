'use strict';
// HTTP-layer smoke test without a browser: enrol, open, vote, revoke+advance, close, tally, audit, restart replay.
const test = require('node:test'); const assert = require('node:assert/strict');
const os = require('os'); const fs = require('fs'); const path = require('path');
const { App } = require('../server/app'); const { Voter } = require('../src/client'); const ZK = require('../src/zk');
test.after(() => ZK.shutdown());
const call = (app, method, p, body = {}, tok = 'tok') => app.route({ method, headers: { 'x-admin-token': tok } }, new URL('http://x' + p), body);
test('server: full election through the API survives a restart', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvrf-')); const params = { name: 'Smoke', candidates: ['A', 'B'], depth: 10, trustees: 3, threshold: 2, f: 1 };
  const app = await App.create({ dataDir: dir, adminToken: 'tok', electionParams: params });
  const vs = []; for (let i = 0; i < 3; i++) { const v = await Voter.create(); const r = await call(app, 'POST', '/api/admin/enroll', { regNo: 'S' + i, finger: 'f' + i, commitment: v.commitment.toString() }); v.setIndex(r.index); vs.push(v); }
  await assert.rejects(() => call(app, 'POST', '/api/admin/enroll', { regNo: 'X', finger: 'f0', commitment: '5' }));
  await call(app, 'POST', '/api/admin/open');
  for (const v of vs) v.sync(await call(app, 'GET', '/api/public'));
  assert.ok((await call(app, 'POST', '/api/vote', { msg: await vs[0].vote(1) })).ok);
  await call(app, 'POST', '/api/admin/revoke', { regNo: 'S2' }); await call(app, 'POST', '/api/admin/open');
  const view = await call(app, 'GET', '/api/public'); assert.equal(vs[2].sync(view), false); assert.equal(vs[1].sync(view), true);
  assert.ok((await call(app, 'POST', '/api/vote', { msg: await vs[1].vote(0) })).ok);
  await call(app, 'POST', '/api/admin/close'); const fin = await call(app, 'POST', '/api/admin/finalize'); assert.deepEqual(fin.counts, [1, 1]);
  assert.ok((await call(app, 'GET', '/api/audit')).ok);
  const app2 = await App.create({ dataDir: dir, adminToken: 'tok' });
  assert.deepEqual((await call(app2, 'GET', '/api/tally')).counts, [1, 1]); assert.ok((await call(app2, 'GET', '/api/audit')).ok);
  assert.deepEqual((await call(app2, 'GET', '/api/board')).entries.map((e) => e.type), ['checkpoint', 'ballot', 'checkpoint', 'ballot', 'close']);
});
