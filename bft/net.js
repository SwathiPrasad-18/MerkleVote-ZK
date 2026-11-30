'use strict';
// Orchestrates a REAL CometBFT network of n validator processes (single host, loopback TCP) with MerkleVote-RF ABCI
// apps, per-link fault-injection proxies, and an RPC client. Not a simulation: every node is a separate OS process
// running unmodified CometBFT consensus; the app processes are separate Node processes.
const { spawn, execFileSync } = require('child_process'); const fs = require('fs'); const path = require('path'); const http = require('http');
const { LinkProxy } = require('./proxy');
const CMT = process.env.CMT_BIN || 'cometbft';
const port = (base, i) => base + i * 10;
class Net {
  constructor({ dir, n = 4, basePort = 21000, chainId = 'mvrf-test', commitTimeout = '1s' }) { Object.assign(this, { dir, n, basePort, chainId, commitTimeout }); this.procs = {}; this.links = {}; }
  p2p(i) { return port(this.basePort, i); } rpc(i) { return port(this.basePort + 1, i); } abci(i) { return port(this.basePort + 2, i); } statusPort(i) { return port(this.basePort + 3, i); }
  link(i, j) { return this.basePort - 10000 + i * 100 + j; }   // 11000-20303: below the ephemeral range
  home(i) { return path.join(this.dir, `node${i}`); }
  init(electionFile) {
    this.electionFile = electionFile; fs.rmSync(this.dir, { recursive: true, force: true }); fs.mkdirSync(this.dir, { recursive: true });
    const vals = []; this.ids = [];
    for (let i = 0; i < this.n; i++) {
      execFileSync(CMT, ['init', '--home', this.home(i)], { stdio: 'ignore' });
      const pv = JSON.parse(fs.readFileSync(path.join(this.home(i), 'config', 'priv_validator_key.json')));
      vals.push({ address: pv.address, pub_key: pv.pub_key, power: '10', name: `node${i}` });
      this.ids.push(execFileSync(CMT, ['show-node-id', '--home', this.home(i)]).toString().trim());
    }
    const gen = JSON.parse(fs.readFileSync(path.join(this.home(0), 'config', 'genesis.json'))); gen.chain_id = this.chainId; gen.validators = vals; gen.genesis_time = new Date().toISOString();
    for (let i = 0; i < this.n; i++) {
      fs.writeFileSync(path.join(this.home(i), 'config', 'genesis.json'), JSON.stringify(gen, null, 1));
      const peers = []; for (let j = i + 1; j < this.n; j++) peers.push(`${this.ids[j]}@127.0.0.1:${this.link(i, j)}`); // lower index dials higher, via the (i,j) proxy
      let c = fs.readFileSync(path.join(this.home(i), 'config', 'config.toml'), 'utf8');
      const set = (sec, k, v) => { const re = sec === 'base' ? new RegExp(`(^)${k} = .*`, 'm') : new RegExp(`(\\[${sec}\\][\\s\\S]*?\\n)${k} = .*`); if (!re.test(c)) throw new Error('config key ' + sec + '.' + k); c = c.replace(re, `$1${k} = ${v}`); };
      set('base', 'proxy_app', `"tcp://127.0.0.1:${this.abci(i)}"`); set('base', 'moniker', `"node${i}"`); set('base', 'log_level', '"info"');
      set('rpc', 'laddr', `"tcp://127.0.0.1:${this.rpc(i)}"`); set('rpc', 'timeout_broadcast_tx_commit', '"30s"');
      set('p2p', 'laddr', `"tcp://127.0.0.1:${this.p2p(i)}"`); set('p2p', 'persistent_peers', `"${peers.join(',')}"`);
      set('p2p', 'pex', 'false'); set('p2p', 'addr_book_strict', 'false'); set('p2p', 'allow_duplicate_ip', 'true');
      set('consensus', 'timeout_commit', `"${this.commitTimeout}"`);
      fs.writeFileSync(path.join(this.home(i), 'config', 'config.toml'), c);
    }
    return this;
  }
  async startProxies() { for (let i = 0; i < this.n; i++) for (let j = i + 1; j < this.n; j++) { const p = new LinkProxy(this.link(i, j), this.p2p(j), `${i}-${j}`); await p.start(); this.links[`${i}-${j}`] = p; } }
  setLink(i, j, mode) { const [a, b] = i < j ? [i, j] : [j, i]; this.links[`${a}-${b}`].set(mode); }
  isolate(i) { for (let j = 0; j < this.n; j++) if (j !== i) this.setLink(i, j, { kind: 'block' }); }
  healAll() { for (const p of Object.values(this.links)) p.set({ kind: 'pass' }); }
  allLinks(mode) { for (const p of Object.values(this.links)) p.set(mode); }
  startNode(i, { byzantine = null } = {}) {
    const logA = fs.openSync(path.join(this.dir, `app${i}.log`), 'a'); const logC = fs.openSync(path.join(this.dir, `cmt${i}.log`), 'a');
    const args = [path.join(__dirname, 'app.js'), '--abci', this.abci(i), '--status', this.statusPort(i), '--election', this.electionFile]; if (byzantine) args.push('--byzantine', byzantine);
    const app = spawn(process.execPath, args, { stdio: ['ignore', logA, logA] });
    const cmt = spawn(CMT, ['start', '--home', this.home(i)], { stdio: ['ignore', logC, logC] });
    this.procs[i] = { app, cmt, startedAt: Date.now() };
    return this.procs[i];
  }
  crash(i) { const p = this.procs[i]; if (!p) return; p.cmt.kill('SIGKILL'); p.app.kill('SIGKILL'); delete this.procs[i]; }
  async startAll(opts = {}) { await this.startProxies(); for (let i = 0; i < this.n; i++) this.startNode(i, (opts.byzantine || {})[i] ? { byzantine: opts.byzantine[i] } : {}); }
  stopAll() { for (const i of Object.keys(this.procs)) this.crash(Number(i)); return Promise.all(Object.values(this.links).map((p) => p.stop())); }
  // ---- RPC
  call(i, method, params = {}, timeoutMs = 40000) {
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
    return new Promise((resolve) => {
      const req = http.request({ host: '127.0.0.1', port: this.rpc(i), method: 'POST', path: '/', headers: { 'content-type': 'application/json' }, timeout: timeoutMs }, (res) => { let d = ''; res.on('data', (c) => (d += c)); res.on('end', () => { try { resolve(JSON.parse(d)); } catch (e) { resolve({ error: { message: 'bad json' } }); } }); });
      req.on('error', (e) => resolve({ error: { message: e.message } })); req.on('timeout', () => { req.destroy(); resolve({ error: { message: 'timeout' } }); }); req.end(body);
    });
  }
  async submit(i, entry, timeoutMs = 40000) {
    const t0 = Date.now(); const r = await this.call(i, 'broadcast_tx_commit', { tx: Buffer.from(JSON.stringify(entry)).toString('base64') }, timeoutMs); const ms = Date.now() - t0;
    if (r.error) return { ok: false, ms, error: r.error.message || JSON.stringify(r.error), node: i };
    const ct = r.result.check_tx, tr = r.result.tx_result;
    return { ok: ct.code === 0 && tr.code === 0, ms, height: Number(r.result.height), checkCode: ct.code, checkLog: ct.log, code: tr.code, log: tr.log, node: i };
  }
  status(i) { return new Promise((resolve) => { http.get({ host: '127.0.0.1', port: this.statusPort(i), path: '/', timeout: 5000 }, (res) => { let d = ''; res.on('data', (c) => (d += c)); res.on('end', () => { try { resolve(JSON.parse(d)); } catch (e) { resolve(null); } }); }).on('error', () => resolve(null)); }); }
  entries(i) { return new Promise((resolve) => { http.get({ host: '127.0.0.1', port: this.statusPort(i), path: '/entries' }, (res) => { let d = ''; res.on('data', (c) => (d += c)); res.on('end', () => resolve(JSON.parse(d).entries)); }).on('error', () => resolve(null)); }); }
  async height(i) { const r = await this.call(i, 'status', {}, 3000); return r.result ? Number(r.result.sync_info.latest_block_height) : -1; }
  async waitHeight(i, h, maxMs = 60000) { const t0 = Date.now(); while (Date.now() - t0 < maxMs) { if ((await this.height(i)) >= h) return Date.now() - t0; await sleep(200); } return -1; }
  async waitReady(maxMs = 60000) { const t0 = Date.now(); for (let i = 0; i < this.n; i++) if (this.procs[i] && (await this.waitHeight(i, 1, maxMs)) < 0) return -1; return Date.now() - t0; }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
module.exports = { Net, sleep };
