#!/usr/bin/env node
'use strict';
// Independent auditor for a MerkleVote-RF pilot. Uses only public data and trusts only what YOU pin:
//   node deploy/audit-cli.js --url https://<host>:8443 --trust trust.json [--vk-sha256 <hex> --regvk-sha256 <hex>] [--insecure]
// trust.json = the published { chainId, validators } (or pass --fingerprint <16 hex> from the election notice).
// It (1) authenticates the ballot log against > 2/3 of the pinned validators, (2) replays every entry through the
// public acceptance rules, (3) re-verifies every registration proof and the issuance log, (4) checks the tally proofs.
const fs = require('fs'); const https = require('https'); const http = require('http'); const crypto = require('crypto');
const g = require('../src/crypto/group'); const { auditBallotLog, combineTally } = require('../src/trustee'); const { chainEntries } = require('./chain');
const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d; };
const base = arg('url'); if (!base) { console.error('usage: audit-cli.js --url https://host:8443 --trust trust.json | --fingerprint <hex>'); process.exit(2); }
const insecure = process.argv.includes('--insecure');
const req = (path, body) => new Promise((resolve, reject) => { const u = new URL(path, base); const mod = u.protocol === 'https:' ? https : http;
  const r = mod.request(u, { method: body ? 'POST' : 'GET', headers: { 'content-type': 'application/json' }, rejectUnauthorized: !insecure, timeout: 60000 }, (res) => { let d = ''; res.on('data', (c) => (d += c)); res.on('end', () => { try { resolve(JSON.parse(d)); } catch (e) { reject(new Error('bad response for ' + path)); } }); });
  r.on('error', reject); r.end(body ? JSON.stringify(body) : undefined); });
const sha = (o) => crypto.createHash('sha256').update(JSON.stringify(o)).digest('hex');
(async () => {
  await require('../src/merkle').ready(); await require('../src/rf/escrow').ready();     // Poseidon / BabyJubJub tables
  const ex = await req('/api/export'); const cfg = ex.config;
  let trust = ex.trust; const pinned = arg('trust') ? JSON.parse(fs.readFileSync(arg('trust'), 'utf8')) : null;
  const fp = g.sha256Hex(g.canon({ chainId: trust.chainId, validators: trust.validators })).slice(0, 16);
  if (pinned) { if (g.canon({ chainId: pinned.chainId, validators: pinned.validators }) !== g.canon({ chainId: trust.chainId, validators: trust.validators })) throw new Error('validator set served by the server differs from your pinned trust.json'); trust = pinned; }
  else if (arg('fingerprint')) { if (arg('fingerprint') !== fp) throw new Error(`validator fingerprint ${fp} differs from the published ${arg('fingerprint')}`); }
  else console.warn('WARNING: no --trust/--fingerprint given; trusting the validator set the server serves (only checks internal consistency).');
  if (arg('vk-sha256') && sha(ex.vk) !== arg('vk-sha256')) throw new Error('eligibility verification key differs from the published hash');
  if (arg('regvk-sha256') && sha(ex.regVk) !== arg('regvk-sha256')) throw new Error('registration verification key differs from the published hash');
  const P = g.toFr(g.sha256Hex(g.canon(Object.fromEntries(Object.entries(cfg).filter(([k]) => k !== 'P'))))).toString(); if (P !== cfg.P) throw new Error('election manifest digest P does not match its contents');
  console.log(`election ${cfg.name} · manifest P ${cfg.P.slice(0, 16)}… · validators ${trust.validators.length} (fingerprint ${fp})`);
  const fetch = (m, p) => req('/api/chain/' + m, p || {}).then((r) => (r && !r.error ? r : null)).catch(() => null);
  const ce = await chainEntries(trust, fetch, { onProgress: (p) => process.stderr.write(`\r${p.phase} ${p.at}/${p.of}   `) }); process.stderr.write('\n');
  if (!ce.ok) throw new Error('chain authentication failed: ' + ce.reason);
  console.log(`ballot log: ${ce.entries.length} entries, root ${ce.rootHex.slice(0, 16)}… anchored at height ${ce.anchorHeight} (top ${ce.topHeight}, ${ce.signers} signers)`);
  const vk = arg('vk') ? JSON.parse(fs.readFileSync(arg('vk'), 'utf8')) : ex.vk;
  const regVk = arg('regvk') ? JSON.parse(fs.readFileSync(arg('regvk'), 'utf8')) : ex.regVk;
  const a = await auditBallotLog({ cfg, vk, regVk, entries: ce.entries, issuance: ex.issuance, anchor: { rootHex: ce.rootHex } });
  if (!a.ok) throw new Error('log audit FAILED: ' + a.reason);
  const types = ce.entries.reduce((m, e) => ((m[e.type] = (m[e.type] || 0) + 1), m), {});
  console.log(`replay OK: ${a.accepted} ballots accepted; entries by type ${JSON.stringify(types)}; issuance log OK (${ex.issuance.records.length} registrations, every REG proof verified)`);
  if (!ex.tally) { console.log('no tally published yet'); process.exit(0); }
  if (JSON.stringify(a.aggregate) !== JSON.stringify(ex.tally.aggregate)) throw new Error('published aggregate differs from the recomputed one');
  const t = combineTally({ cfg, aggregate: a.aggregate, partials: ex.tally.partials, rootHex: ce.rootHex }); if (!t.ok) throw new Error('tally proofs FAILED: ' + t.reason);
  if (JSON.stringify(t.counts) !== JSON.stringify(ex.tally.counts)) throw new Error('published counts differ from the verified decryption');
  console.log('tally verified: ' + cfg.candidates.map((c, i) => `${c} ${t.counts[i]}`).join(', '));
  console.log('AUDIT PASSED'); process.exit(0);
})().catch((e) => { console.error('AUDIT FAILED:', e.message); process.exit(1); });
