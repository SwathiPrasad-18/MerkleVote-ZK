'use strict';
// MerkleVote-RF distributed experiments on a REAL 4-validator CometBFT network (single host, loopback TCP,
// separate OS processes). Usage: node bft/experiments.js <S1|S2|...|S9> <outDir>
// Every scenario: fresh election + fresh chain; ends with an agreement check (same log + app hash on all live
// nodes), a log reconstruction from CometBFT blocks, and the auditor replay. Raw results -> <outDir>/<S>.json
const fs = require('fs'); const path = require('path'); const os = require('os');
const { Net, sleep } = require('./net'); const { build } = require('./fixture');
const SRC = path.join(__dirname, '..', 'src');
const SM = require(path.join(SRC, 'statemachine')); const LOG = require(path.join(SRC, 'log')); const g = require(path.join(SRC, 'crypto', 'group'));
const dkg = require(path.join(SRC, 'crypto', 'dkg')); const el = require(path.join(SRC, 'crypto', 'elgamal')); const { combineTally } = require(path.join(SRC, 'trustee'));

const S = process.argv[2]; const OUT = process.argv[3] || path.join(__dirname, '..', 'results', 'bft');
fs.mkdirSync(OUT, { recursive: true });
const R = { scenario: S, started: new Date().toISOString(), env: { host: os.hostname(), cpus: os.cpus().length, cpu: os.cpus()[0].model, node: process.version, cometbft: '0.38.17', topology: 'single host, 4 validator processes, loopback TCP via per-link proxies' }, events: [] };
const ev = (name, data) => { const x = { t: Date.now(), name, ...data }; R.events.push(x); console.log(name, JSON.stringify(data)); return x; };

async function agreement(net, nodes) {
  const st = []; for (const i of nodes) st.push({ i, s: await net.status(i) });
  const hashes = st.map((x) => x.s && x.s.appHash); const sizes = st.map((x) => x.s && x.s.size);
  return { nodes, heights: st.map((x) => x.s && x.s.height), sizes, appHashes: hashes, agree: hashes.every((h) => h === hashes[0]) && sizes.every((n) => n === sizes[0]) };
}
// Rebuild the ballot log from CometBFT blocks + block_results (independent of the app's own state)
async function logFromChain(net, i) {
  const H = await net.height(i); const entries = [];
  for (let h = 1; h <= H; h++) {
    const b = await net.call(i, 'block', { height: String(h) }); const br = await net.call(i, 'block_results', { height: String(h) });
    const txs = (b.result && b.result.block.data.txs) || []; const res = (br.result && br.result.txs_results) || [];
    txs.forEach((t, k) => { if (res[k] && res[k].code === 0) entries.push(JSON.parse(Buffer.from(t, 'base64').toString())); });
  }
  return entries;
}
async function audit(fx, entries) {
  const s = SM.initState(); let agg = null; let ballots = 0;
  for (let k = 0; k < entries.length; k++) {
    const v = await SM.validate(fx.e.cfg, fx.e.vk, s, entries[k]); if (!v.ok) return { ok: false, at: k, reason: v.reason };
    SM.apply(s, entries[k]);
    if (entries[k].type === 'ballot') { ballots++; const cts = entries[k].ballot.cts.map(el.ctFromHex); agg = agg ? agg.map((a, j) => ({ c1: g.add(a.c1, cts[j].c1), c2: g.add(a.c2, cts[j].c2) })) : cts; }
  }
  const rootHex = entries.length ? Buffer.from(LOG.MTH(entries.map((e) => LOG.leafH(Buffer.from(g.canon(e)))), 0, entries.length)).toString('hex') : '';
  return { ok: true, ballots, revoked: s.revoked.size, closed: !s.open, rootHex, aggregate: agg ? agg.map(el.ctToHex) : null };
}
async function tally(fx, a) {
  if (!a.aggregate) return null; const cfg = fx.e.cfg; const ctx = 'dec|' + cfg.electionId + '|' + a.rootHex;
  const partials = fx.e.trustees.slice(0, cfg.t).map((t) => ({ index: t.index, parts: dkg.partialDecrypt(t.index, t.share, cfg.publicShares[t.index], a.aggregate.map((c) => c.c1), ctx) }));
  return combineTally({ cfg, aggregate: a.aggregate, partials, rootHex: a.rootHex });
}
async function finish(net, fx, nodes, truth) {
  await sleep(2500); const ag = await agreement(net, nodes); ev('agreement', ag);
  const chainLog = await logFromChain(net, nodes[0]); const appLog = await net.entries(nodes[0]);
  const same = JSON.stringify(chainLog) === JSON.stringify(appLog); const a = await audit(fx, chainLog);
  const rootMatches = a.ok && a.rootHex === ag.appHashes[0];
  const t = a.ok && a.closed ? await tally(fx, a) : null;
  R.final = { agreement: ag.agree, chainLogEqualsAppLog: same, auditOk: a.ok, auditReason: a.reason || null, rootMatchesAppHash: rootMatches, entries: chainLog.map((e) => e.type), counts: t && t.ok ? t.counts : null, expectedCounts: truth || null };
  ev('final', R.final);
}
const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];
const quantiles = (xs) => { const s = [...xs].sort((a, b) => a - b); const q = (p) => s[Math.min(s.length - 1, Math.floor(p * s.length))]; return { n: s.length, min: s[0], p50: q(0.5), p90: q(0.9), p99: q(0.99), max: s[s.length - 1], mean: +(s.reduce((x, y) => x + y, 0) / s.length).toFixed(1) }; };

const scenarios = {
  // S1 latency / throughput / time-to-activate revocation, honest network
  async S1() {
    const V = Number(process.env.V || 60); const fx = await build({ voters: V, dir: OUT + '/fx-S1' }); const truth = [0, 0, 0];
    const ballots = []; for (let i = 2; i < V; i++) { ballots.push({ i, c: i % 3, b: await fx.ballot(i, i % 3) }); }
    const net = new Net({ dir: '/tmp/mvrf-S1', n: 4 }).init(fx.electionFile); await net.startAll(); ev('ready', { ms: await net.waitReady() });
    ev('checkpoint', await net.submit(0, fx.ckptEntry));
    const seq = ballots.slice(0, Math.floor(ballots.length / 2)), burst = ballots.slice(seq.length);
    const lat = []; for (const x of seq) { const r = await net.submit(lat.length % 4, x.b); lat.push(r.ms); if (r.ok) truth[x.c]++; else ev('unexpected_reject', r); }
    R.sequentialLatencyMs = quantiles(lat); ev('sequential', R.sequentialLatencyMs);
    const t0 = Date.now(); const rs = await Promise.all(burst.map((x, k) => net.submit(k % 4, x.b))); const dt = Date.now() - t0;
    rs.forEach((r, k) => { if (r.ok) truth[burst[k].c]++; }); R.burst = { txs: burst.length, okCount: rs.filter((r) => r.ok).length, totalMs: dt, txPerSec: +(burst.length / (dt / 1000)).toFixed(2), latency: quantiles(rs.map((r) => r.ms)), heights: [...new Set(rs.map((r) => r.height))].length }; ev('burst', R.burst);
    const rv = []; for (const i of [0, 1]) { const r = await net.submit(i % 4, await fx.revokeEntry(i)); rv.push(r.ms); } R.revocationActivationMs = rv; ev('revocations', { ms: rv });
    const late = await net.submit(3, await fx.ballot(0, 0)); ev('revoked_voter_after_activation', late);
    ev('close', await net.submit(1, fx.closeEntry())); await finish(net, fx, [0, 1, 2, 3], truth); await net.stopAll();
  },
  // L: repeated latency run (for step 8 statistics): interleaved ballots and revocations on an honest network.
  // Env: RUN (repetition index; sets ports), V (voters). Voters 0..V/3-1 are revoked; the rest vote.
  async L() {
    const run = Number(process.env.RUN || 0); const V = Number(process.env.V || 24); const nRev = Math.floor(V / 3);
    const fx = await build({ voters: V, dir: OUT + `/fx-L${run}` }); const bs = {}; for (let i = nRev; i < V; i++) bs[i] = await fx.ballot(i, i % 3);
    const net = new Net({ dir: `/tmp/mvrf-L${run}`, n: 4, basePort: 30000 + 1000 * run }).init(fx.electionFile); await net.startAll(); ev('ready', { ms: await net.waitReady() });
    ev('checkpoint', await net.submit(0, fx.ckptEntry)); const ballotMs = [], revokeMs = []; const truth = [0, 0, 0]; let r = 0, b = nRev, k = 0;
    while (r < nRev || b < V) {
      if (r < nRev && (k % 3 === 2 || b >= V)) { const x = await net.submit(k % 4, await fx.revokeEntry(r)); if (!x.ok) ev('reject', x); revokeMs.push(x.ms); r++; }
      else { const x = await net.submit(k % 4, bs[b]); if (x.ok) truth[b % 3]++; else ev('reject', x); ballotMs.push(x.ms); b++; }
      k++;
    }
    R.ballotLatencyMs = ballotMs; R.revocationLatencyMs = revokeMs; ev('latencies', { ballots: quantiles(ballotMs), revocations: quantiles(revokeMs) });
    ev('close', await net.submit(1, fx.closeEntry())); await finish(net, fx, [0, 1, 2, 3], truth); await net.stopAll();
  },
  // S2 crash and restart (block replay through full validation)
  async S2() {
    const fx = await build({ voters: 8, dir: OUT + '/fx-S2' }); const bs = []; for (let i = 0; i < 8; i++) bs.push(await fx.ballot(i, i % 3));
    const net = new Net({ dir: '/tmp/mvrf-S2', n: 4, basePort: 21000 }).init(fx.electionFile); await net.startAll(); ev('ready', { ms: await net.waitReady() });
    ev('checkpoint', await net.submit(0, fx.ckptEntry)); for (const i of [0, 1]) ev('ballot', await net.submit(i, bs[i]));
    net.crash(3); ev('crash', { node: 3 });
    for (const i of [2, 3, 4, 5]) ev('ballot_with_3_of_4', await net.submit(i % 3, bs[i]));
    ev('revoke_while_node3_down', await net.submit(1, await fx.revokeEntry(6)));
    const tR = Date.now(); net.startNode(3); ev('restart', { node: 3 });
    const target = await net.height(0); let rec = -1; for (let k = 0; k < 300; k++) { const s3 = await net.status(3), s0 = await net.status(0); if (s3 && s0 && s3.height >= target && s3.appHash === s0.appHash) { rec = Date.now() - tR; break; } await sleep(200); }
    R.recoveryMs = rec; ev('recovered', { ms: rec, replayedToHeight: target });
    ev('ballot_after_recovery_via_node3', await net.submit(3, bs[7]));
    ev('close', await net.submit(0, fx.closeEntry())); await finish(net, fx, [0, 1, 2, 3], [2, 3, 2]); await net.stopAll(); // ballots 0-5 (choices 0,1,2,0,1,2) + ballot 7 (choice 1)
  },
  // S3 loss of quorum (2 of 4 down): no commit; liveness returns with quorum
  async S3() {
    const fx = await build({ voters: 4, dir: OUT + '/fx-S3' }); const b0 = await fx.ballot(0, 1), b1 = await fx.ballot(1, 1);
    const net = new Net({ dir: '/tmp/mvrf-S3', n: 4, basePort: 22000 }).init(fx.electionFile); await net.startAll(); ev('ready', { ms: await net.waitReady() });
    ev('checkpoint', await net.submit(0, fx.ckptEntry)); ev('ballot', await net.submit(0, b0));
    const h0 = await net.height(0); net.crash(2); net.crash(3); ev('crash', { nodes: [2, 3] });
    const pending = net.submit(0, b1, 120000); await sleep(15000); const h1 = await net.height(0);
    ev('no_progress_check', { heightBefore: h0, heightAfter15s: h1, stalled: h1 <= h0 + 1 });
    const tR = Date.now(); net.startNode(2); net.startNode(3); ev('restart', { nodes: [2, 3] });
    const r = await pending; R.quorumRestoreToCommitMs = Date.now() - tR; ev('pending_ballot_result', { ...r, msAfterRestart: R.quorumRestoreToCommitMs });
    ev('close', await net.submit(1, fx.closeEntry())); await finish(net, fx, [0, 1, 2, 3], [0, 2, 0]); await net.stopAll();
  },
  // S4 partition: isolate node 0; majority continues; node 0 cannot commit alone; heal and catch up
  async S4() {
    const fx = await build({ voters: 6, dir: OUT + '/fx-S4' }); const bs = []; for (let i = 0; i < 6; i++) bs.push(await fx.ballot(i, i % 2));
    const net = new Net({ dir: '/tmp/mvrf-S4', n: 4, basePort: 23000 }).init(fx.electionFile); await net.startAll(); ev('ready', { ms: await net.waitReady() });
    ev('checkpoint', await net.submit(1, fx.ckptEntry)); net.isolate(0); ev('partition', { isolated: 0 });
    for (const i of [0, 1, 2]) ev('ballot_majority_side', await net.submit(1 + (i % 3), bs[i]));
    ev('revoke_majority_side', await net.submit(2, await fx.revokeEntry(5)));
    const isolatedSubmit = net.submit(0, bs[3], 120000); await sleep(8000);
    const hs = [await net.height(0), await net.height(1)]; ev('during_partition', { heightIsolated: hs[0], heightMajority: hs[1] });
    const tH = Date.now(); net.healAll(); ev('heal', {});
    const r = await isolatedSubmit; ev('isolated_tx_result', { ...r, msAfterHeal: Date.now() - tH });
    let rec = -1; for (let k = 0; k < 300; k++) { const a = await net.status(0), b = await net.status(1); if (a && b && a.appHash === b.appHash && a.height >= b.height - 1) { rec = Date.now() - tH; break; } await sleep(200); }
    R.catchUpMs = rec; ev('caught_up', { ms: rec });
    ev('revoked_after_heal', await net.submit(0, bs[5]));
    ev('close', await net.submit(3, fx.closeEntry())); await finish(net, fx, [0, 1, 2, 3], [2, 2, 0]); await net.stopAll();
  },
  // S5 link delay 0 / 100 / 300 ms
  async S5() {
    const per = 6; const fx = await build({ voters: per * 3, dir: OUT + '/fx-S5' }); const bs = []; for (let i = 0; i < per * 3; i++) bs.push(await fx.ballot(i, 0));
    const net = new Net({ dir: '/tmp/mvrf-S5', n: 4, basePort: 24000 }).init(fx.electionFile); await net.startAll(); ev('ready', { ms: await net.waitReady() });
    ev('checkpoint', await net.submit(0, fx.ckptEntry)); R.delay = {};
    for (const [k, ms] of [[0, 0], [1, 100], [2, 300]]) {
      net.allLinks(ms ? { kind: 'delay', ms } : { kind: 'pass' }); await sleep(3000);
      const lat = []; for (let j = 0; j < per; j++) { const r = await net.submit(j % 4, bs[k * per + j]); lat.push(r.ms); if (!r.ok) ev('reject', r); }
      R.delay[ms] = quantiles(lat); ev('delay', { ms, latency: R.delay[ms] });
    }
    net.allLinks({ kind: 'pass' }); ev('close', await net.submit(0, fx.closeEntry())); await finish(net, fx, [0, 1, 2, 3], [per * 3, 0, 0]); await net.stopAll();
  },
  // S6 connection resets (models loss at the transport level: each chunk resets its link with probability p)
  async S6() {
    const fx = await build({ voters: 8, dir: OUT + '/fx-S6' }); const bs = []; for (let i = 0; i < 8; i++) bs.push(await fx.ballot(i, 1));
    const net = new Net({ dir: '/tmp/mvrf-S6', n: 4, basePort: 25000 }).init(fx.electionFile); await net.startAll(); ev('ready', { ms: await net.waitReady() });
    ev('checkpoint', await net.submit(0, fx.ckptEntry)); net.allLinks({ kind: 'reset', p: 0.02 }); ev('resets_on', { p: 0.02 });
    const lat = []; let ok = 0; for (let j = 0; j < 8; j++) { const r = await net.submit(j % 4, bs[j], 90000); lat.push(r.ms); if (r.ok) ok++; else ev('reject_or_timeout', r); }
    R.resetLatency = quantiles(lat); R.resetCommitted = ok; R.linkStats = Object.fromEntries(Object.entries(net.links).map(([k, p]) => [k, p.stats])); ev('under_resets', { latency: R.resetLatency, committed: ok, links: R.linkStats });
    net.allLinks({ kind: 'pass' }); ev('close', await net.submit(0, fx.closeEntry())); await finish(net, fx, [0, 1, 2, 3], [0, ok, 0]); await net.stopAll();
  },
  // S7 revocation concurrent with the same voter's ballot, submitted to different nodes at the same instant
  async S7() {
    const K = Number(process.env.K || 10); const fx = await build({ voters: K, dir: OUT + '/fx-S7' }); const bs = []; for (let i = 0; i < K; i++) bs.push(await fx.ballot(i, 2));
    const net = new Net({ dir: '/tmp/mvrf-S7', n: 4, basePort: 26000 }).init(fx.electionFile); await net.startAll(); ev('ready', { ms: await net.waitReady() });
    ev('checkpoint', await net.submit(0, fx.ckptEntry)); R.races = []; let counted = 0;
    for (let i = 0; i < K; i++) {
      const rv = await fx.revokeEntry(i); const [a, b] = await Promise.all([net.submit(i % 4, rv), net.submit((i + 2) % 4, bs[i])]);
      const race = { voter: i, revoke: { ok: a.ok, height: a.height, log: a.log || a.checkLog || a.error }, ballot: { ok: b.ok, height: b.height, log: b.log || b.checkLog || b.error } };
      if (b.ok) counted++; R.races.push(race); ev('race', race);
    }
    ev('close', await net.submit(1, fx.closeEntry())); await finish(net, fx, [0, 1, 2, 3], [0, 0, counted]);
    R.raceSummary = { races: K, ballotFirst: R.races.filter((r) => r.ballot.ok).length, revokeFirst: R.races.filter((r) => !r.ballot.ok).length, allRevocationsActivated: R.races.every((r) => r.revoke.ok) };
    ev('race_summary', R.raceSummary); await net.stopAll();
  },
  // S8 one validator runs a faulty app that accepts everything; a revoked voter's ballot is sent to it
  async S8() {
    const fx = await build({ voters: 6, dir: OUT + '/fx-S8' }); const bs = []; for (let i = 0; i < 6; i++) bs.push(await fx.ballot(i, 0));
    const net = new Net({ dir: '/tmp/mvrf-S8', n: 4, basePort: 27000 }).init(fx.electionFile); await net.startAll({ byzantine: { 3: 'accept-all' } }); ev('ready', { ms: await net.waitReady() });
    ev('checkpoint', await net.submit(0, fx.ckptEntry)); ev('revoke', await net.submit(0, await fx.revokeEntry(0)));
    ev('revoked_ballot_via_faulty_node3', await net.submit(3, bs[0], 30000));
    for (const i of [1, 2, 3]) ev('honest_ballot', await net.submit(i % 3, bs[i]));
    await sleep(3000); const st3 = await net.status(3); const cmtLog = fs.readFileSync('/tmp/mvrf-S8/cmt3.log', 'utf8');
    R.faultyNode = { status: st3 && { height: st3.height, size: st3.size, appHash: st3.appHash }, appHashMismatchLogged: /wrong Block\.Header\.AppHash|AppHash/.test(cmtLog) && /CONSENSUS FAILURE|wrong/.test(cmtLog), processAlive: !net.procs[3].cmt.exitCode && net.procs[3].cmt.exitCode !== 0 };
    ev('faulty_node_state', R.faultyNode);
    ev('close', await net.submit(1, fx.closeEntry())); await finish(net, fx, [0, 1, 2], [3, 0, 0]); await net.stopAll();
  },
  // S9 equivocation attempt: a second process signs with validator 3's key ("twin"), connected to nodes 0-2
  async S9() {
    const fx = await build({ voters: 12, dir: OUT + '/fx-S9' }); const bs = []; for (let i = 0; i < 12; i++) bs.push(await fx.ballot(i, 1));
    const net = new Net({ dir: '/tmp/mvrf-S9', n: 4, basePort: 28000 }).init(fx.electionFile);
    // twin: copy node3's home (same validator key), new node key, own ports; it dials nodes 0..2 directly
    const twin = path.join(net.dir, 'twin'); fs.cpSync(net.home(3), twin, { recursive: true }); fs.rmSync(path.join(twin, 'config', 'node_key.json'));
    require('child_process').execFileSync(process.env.CMT_BIN || 'cometbft', ['gen-node-key', '--home', twin], { stdio: 'ignore' });
    let c = fs.readFileSync(path.join(twin, 'config', 'config.toml'), 'utf8'); const tp = 28900;   // below the Linux ephemeral range (32768-60999)
    c = c.replace(/proxy_app = .*/, `proxy_app = "tcp://127.0.0.1:${tp + 2}"`).replace(/laddr = "tcp:\/\/127\.0\.0\.1:\d+"\n/, `laddr = "tcp://127.0.0.1:${tp + 1}"\n`);
    c = c.replace(/(\[p2p\][\s\S]*?\n)laddr = .*/, `$1laddr = "tcp://127.0.0.1:${tp}"`).replace(/persistent_peers = .*/, `persistent_peers = "${[0, 1, 2].map((j) => `${net.ids[j]}@127.0.0.1:${net.p2p(j)}`).join(',')}"`);
    fs.writeFileSync(path.join(twin, 'config', 'config.toml'), c);
    await net.startAll(); ev('ready', { ms: await net.waitReady() });
    const { spawn } = require('child_process'); const la = fs.openSync(path.join(net.dir, 'twin-app.log'), 'a'), lc = fs.openSync(path.join(net.dir, 'twin-cmt.log'), 'a');
    const tApp = spawn(process.execPath, [path.join(__dirname, 'app.js'), '--abci', tp + 2, '--status', tp + 3, '--election', fx.electionFile], { stdio: ['ignore', la, la] });
    const tCmt = spawn(process.env.CMT_BIN || 'cometbft', ['start', '--home', twin], { stdio: ['ignore', lc, lc] }); ev('twin_started', {});
    ev('checkpoint', await net.submit(0, fx.ckptEntry)); const truth = [0, 0, 0];
    for (let i = 0; i < 12; i++) { const r = await net.submit(i % 3, bs[i]); if (r.ok) truth[1]++; else ev('reject', r); }
    await sleep(5000); const H = await net.height(0); let evidence = [];
    for (let h = 1; h <= H; h++) { const b = await net.call(0, 'block', { height: String(h) }); const evs = (b.result && b.result.block.evidence.evidence) || []; for (const x of evs) evidence.push({ height: h, type: x.type, value: x.value && { vote_a_round: x.value.vote_a && x.value.vote_a.round, validator: x.value.vote_a && x.value.vote_a.validator_address } }); }
    R.evidence = evidence; R.twinLog = { doubleSignMentions: (fs.readFileSync(path.join(net.dir, 'cmt0.log'), 'utf8').match(/[Ee]vidence|duplicate/g) || []).length };
    ev('evidence', { count: evidence.length, first: evidence.slice(0, 3) });
    tCmt.kill('SIGKILL'); tApp.kill('SIGKILL');
    ev('close', await net.submit(1, fx.closeEntry())); await finish(net, fx, [0, 1, 2], truth); await net.stopAll();
  },

  // S10 = S8 rerun with light-client receipts. The voter trusts only chain_id + genesis validators; every byte comes
  // from the (possibly faulty) node it asks. Also: forged receipts served by a malicious RPC must be rejected.
  async S10() {
    const LC = require('./lightclient');
    const fx = await build({ voters: 6, dir: OUT + '/fx-S10' }); const bs = []; for (let i = 0; i < 6; i++) bs.push(await fx.ballot(i, 0));
    const net = new Net({ dir: '/tmp/mvrf-S10', n: 4, basePort: 29000 }).init(fx.electionFile); await net.startAll({ byzantine: { 3: 'accept-all' } }); ev('ready', { ms: await net.waitReady() });
    const gen = JSON.parse(fs.readFileSync(path.join(net.home(0), 'config', 'genesis.json'), 'utf8')); const trust = { chainId: gen.chain_id, validators: gen.validators };
    const via = (i, mut) => async (m, p) => { const r = await net.call(i, m, p, 10000); const x = r.result || null; return mut ? mut(m, p, x) : x; };
    const b64 = (e) => Buffer.from(JSON.stringify(e)).toString('base64');
    const timed = async (f) => { const t0 = Date.now(); const r = await f(); return { ...r, verifyMs: Date.now() - t0 }; };
    ev('checkpoint', await net.submit(0, fx.ckptEntry)); ev('revoke', await net.submit(0, await fx.revokeEntry(0)));
    const sub = await net.submit(3, bs[0], 30000); ev('revoked_ballot_via_faulty_node3', sub);           // node 3 claims ok
    const hon = []; for (const i of [1, 2, 3]) { const r = await net.submit(i % 3, bs[i]); hon.push({ i, r }); ev('honest_ballot', r); }
    await sleep(2000); await net.waitHeight(0, Math.max(sub.height || 1, ...hon.map((x) => x.r.height || 1)) + 2, 30000);
    const tx0 = b64(bs[0]); const H = await net.height(0);
    // A: the voter asks the faulty node itself for a receipt at the height it claimed
    ev('receipt_from_faulty_node_at_claimed_height', await timed(() => LC.verifyReceipt(trust, via(3), tx0, sub.height)));
    ev('receipt_from_faulty_node_scan', await timed(() => LC.findAndVerify(trust, via(3), tx0, 1, H)));
    // B: the voter asks an honest node
    const recB = await timed(() => LC.findAndVerify(trust, via(0), tx0, 1, H)); ev('receipt_from_honest_node', recB);
    // C: honest ballots get valid accepting receipts
    for (const { i, r } of hon) ev('honest_ballot_receipt', { i, ...(await timed(() => LC.verifyReceipt(trust, via(r.node), b64(bs[i]), r.height))) });
    // D: forgeries by a malicious RPC (served on top of honest node 0's data)
    const hR = recB.height || sub.height;
    const flipCode = (m, p, x) => { if (m === 'block_results' && x && x.txs_results) x.txs_results = x.txs_results.map((t) => ({ ...t, code: 0, log: '' })); return x; };
    ev('forgery_flip_result_code', await LC.verifyReceipt(trust, via(0, flipCode), tx0, hR));
    const flipBoth = (m, p, x) => { x = flipCode(m, p, x); if (m === 'commit' && x && Number(p.height) === hR + 1) x.signed_header.header.last_results_hash = LC.toHex(LC.resultsHash([{ code: 0 }])); return x; };
    ev('forgery_flip_code_and_header', await LC.verifyReceipt(trust, via(0, flipBoth), tx0, hR));
    const fakeSigs = (m, p, x) => { if (m === 'commit' && x) x.signed_header.commit.signatures = x.signed_header.commit.signatures.map((s) => ({ ...s, signature: Buffer.alloc(64, 7).toString('base64') })); return x; };
    ev('forgery_bad_signatures', await LC.verifyReceipt(trust, via(0, fakeSigs), tx0, hR));
    const injectTx = (m, p, x) => { if (m === 'block' && x && Number(p.height) === hR - 1) x.block.data.txs = [...x.block.data.txs, tx0]; return x; };
    ev('forgery_inject_tx_elsewhere', await LC.verifyReceipt(trust, via(0, injectTx), tx0, hR - 1));
    const wrongTrust = { chainId: trust.chainId, validators: trust.validators.slice(0, 3) };
    ev('wrong_trust_root', await LC.verifyReceipt(wrongTrust, via(0), tx0, hR));
    ev('close', await net.submit(1, fx.closeEntry())); await finish(net, fx, [0, 1, 2], [3, 0, 0]); await net.stopAll();
  },
};

(async () => {
  if (!scenarios[S]) { console.error('unknown scenario', S); process.exit(2); }
  try { await scenarios[S](); R.status = 'completed'; } catch (e) { R.status = 'error'; R.error = String(e && e.stack || e); console.error(e); }
  R.finished = new Date().toISOString(); fs.writeFileSync(path.join(OUT, `${S}${S === 'L' ? (process.env.RUN || 0) : ''}.json`), JSON.stringify(R, null, 1)); process.exit(R.status === 'completed' ? 0 : 1);
})();
