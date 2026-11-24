'use strict';
const path = require('path'); const { Net, sleep } = require('./net'); const { build } = require('./fixture');
(async () => {
  const dir = '/tmp/mvrf-smoke'; const fx = await build({ voters: 3, dir: dir + '-fx' });
  const b0 = await fx.ballot(0, 0), b1 = await fx.ballot(1, 1), b2 = await fx.ballot(2, 2);
  const net = new Net({ dir, n: 4 }).init(fx.electionFile); await net.startAll(); console.log('ready in ms', await net.waitReady(90000));
  const log = async (name, r) => console.log(name, JSON.stringify(r));
  await log('ckpt', await net.submit(0, fx.ckptEntry));
  await log('ballot0@node1', await net.submit(1, b0));
  await log('revoke R1@node2', await net.submit(2, fx.revokeEntry(1)));
  await log('ballot1 (revoked)@node3', await net.submit(3, b1));
  await log('ballot2@node0', await net.submit(0, b2));
  await log('dup ballot0@node2', await net.submit(2, b0));
  await log('close@node1', await net.submit(1, fx.closeEntry()));
  await sleep(2500); for (let i = 0; i < 4; i++) { const s = await net.status(i); console.log('node', i, s.height, s.appHash.slice(0, 16), s.types.join(',')); }
  await net.stopAll(); process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
