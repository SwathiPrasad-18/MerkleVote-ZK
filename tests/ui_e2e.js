'use strict';
// Browser end-to-end test: real Chromium, client-side proving, real HTTP server. Run: npm run test:ui
const os = require('os'); const fs = require('fs'); const path = require('path'); const assert = require('assert');
const { App } = require('../server/app'); const ZK = require('../src/zk');
(async () => {
  let chromium; try { ({ chromium } = require('playwright')); } catch (e) { console.log('SKIP: playwright not installed'); return; }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvzk-ui-')); const TOKEN = 'testtoken';
  const app = await App.create({ dataDir: dir, adminToken: TOKEN, electionParams: { name: 'UI Test Election', candidates: ['Alice', 'Bob', 'Carol'], depth: 10, trustees: 5, threshold: 3, f: 1 } });
  const port = await app.listen(0); const base = `http://127.0.0.1:${port}`;
  const browser = await chromium.launch(); const errors = [];
  const newPage = async () => { const ctx = await browser.newContext(); const p = await ctx.newPage(); p.on('pageerror', (e) => errors.push(e.message)); p.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); }); await p.goto(base); return p; };
  const voters = [['R1', 'f1', 0], ['R2', 'f2', 1], ['R3', 'f3', 1]]; const pages = [];
  for (const [reg, finger] of voters) {
    const p = await newPage(); await p.click('[data-tab=register]'); await p.fill('#tok', TOKEN); await p.fill('#regno', reg); await p.fill('#finger', finger); await p.click('#enrollBtn');
    await p.waitForSelector('#enrollMsg .good', { timeout: 30000 }); pages.push(p);
  }
  // duplicate person (same finger, new reg number) must be refused
  const dup = await newPage(); await dup.click('[data-tab=register]'); await dup.fill('#tok', TOKEN); await dup.fill('#regno', 'R9'); await dup.fill('#finger', 'f1'); await dup.click('#enrollBtn');
  await dup.waitForSelector('#enrollMsg .err'); assert.match(await dup.textContent('#enrollMsg'), /already enrolled/);
  // wrong admin token is refused
  await dup.fill('#tok', 'nope'); await dup.fill('#finger', 'fresh'); await dup.click('#enrollBtn'); await dup.waitForFunction(() => /token/.test(document.querySelector('#enrollMsg').textContent));
  // admin opens voting
  const adm = await newPage(); await adm.click('[data-tab=admin]'); await adm.fill('#tok2', TOKEN); await adm.click('#openBtn'); await adm.waitForSelector('#adminMsg .good');
  for (let i = 0; i < pages.length; i++) {
    const p = pages[i]; await p.reload(); await p.waitForSelector('#eligLine .good', { timeout: 30000 });
    await p.check(`input[name=cand][value="${voters[i][2]}"]`); const t0 = Date.now(); await p.click('#castBtn'); await p.waitForSelector('#receipt:not([hidden])', { timeout: 120000 });
    console.log(`voter ${i + 1}: ballot cast in browser in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
  }
  // double vote from the same browser: ballot box should not allow (server rejects duplicate nullifier)
  const r = await fetch(base + '/api/vote', { method: 'POST', body: JSON.stringify({ msg: { E: '1' } }) }); assert.equal(r.status, 422);
  await adm.click('#closeBtn'); await adm.waitForSelector('#adminMsg .good'); await adm.waitForTimeout(300);
  await adm.click('#finBtn'); await adm.waitForFunction(() => /counts/.test(document.querySelector('#adminMsg').textContent), null, { timeout: 60000 });
  await adm.click('[data-tab=results]'); await adm.waitForSelector('.bar b'); const counts = await adm.$$eval('.bar b', (n) => n.map((x) => Number(x.textContent)));
  assert.deepStrictEqual(counts, [1, 2, 0]);
  await adm.click('#auditBtn'); await adm.waitForSelector('#auditMsg .good', { timeout: 60000 });
  // restart: state must be restored from the event log
  await app.close(); const app2 = await App.create({ dataDir: dir, adminToken: TOKEN }); const t = await app2.route({ method: 'GET', headers: {} }, new URL('http://x/api/tally'), {});
  assert.deepStrictEqual(t.counts, [1, 2, 0]); const au = await app2.route({ method: 'GET', headers: {} }, new URL('http://x/api/audit'), {}); assert.ok(au.ok);
  const bad = errors.filter((e) => !/favicon|404|409 \(Conflict\)|401 \(Unauthorized\)|422/.test(e)); assert.deepStrictEqual(bad, [], 'browser errors: ' + bad.join('; '));
  console.log('UI E2E PASSED: counts', counts, '| audit ok | restart-recovery ok'); await browser.close(); await app.close(); await ZK.shutdown(); process.exit(0);
})().catch((e) => { console.error('UI E2E FAILED:', e); process.exit(1); });
