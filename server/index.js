#!/usr/bin/env node
'use strict';
// Usage: node server/index.js [--port 8080] [--data ./data/default] [--depth 10] [--candidates "Alice,Bob,Carol"]
//        [--trustees 5 --threshold 3 --faults 1] [--scanner sim|r307 --scanner-port /dev/ttyUSB0] [--host 127.0.0.1]
const path = require('path'); const { App } = require('./app'); const { R307Scanner, SimulatedScanner } = require('../hardware/biometric');
const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d; };
(async () => {
  const scanner = arg('scanner', 'sim') === 'r307' ? new R307Scanner({ port: arg('scanner-port', '/dev/ttyUSB0') }) : new SimulatedScanner();
  const app = await App.create({
    dataDir: path.resolve(arg('data', path.join(__dirname, '..', 'data', 'default'))), adminToken: process.env.ADMIN_TOKEN, scanner,
    electionParams: { name: arg('name', 'Student Council Election'), candidates: arg('candidates', 'Alice,Bob,Carol').split(','), depth: Number(arg('depth', 10)), trustees: Number(arg('trustees', 5)), threshold: Number(arg('threshold', 3)), f: Number(arg('faults', 1)) },
  });
  const port = await app.listen(Number(arg('port', 8080)), arg('host', '127.0.0.1'));
  console.log(`MerkleVote-ZK listening on http://${arg('host', '127.0.0.1')}:${port}`);
  console.log(`admin token: ${app.adminToken}   (set ADMIN_TOKEN to fix it; enter it on the Registrar tab)`);
  console.log(`biometric scanner: ${scanner.kind}${scanner.kind === 'simulated' ? '  (no hardware: use --scanner r307 --scanner-port <port> with a sensor attached)' : ''}`);
})().catch((e) => { console.error(e); process.exit(1); });
