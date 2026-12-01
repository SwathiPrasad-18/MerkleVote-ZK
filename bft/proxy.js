'use strict';
// Per-link TCP proxy for fault injection between two CometBFT nodes (single host, loopback).
// Modes: pass | block (refuse + cut) | delay (ms, both directions) | reset (each chunk resets the link with prob p).
const net = require('net');
class LinkProxy {
  constructor(listenPort, targetPort, label) { this.listenPort = listenPort; this.targetPort = targetPort; this.label = label; this.mode = { kind: 'pass' }; this.socks = new Set(); this.stats = { conns: 0, resets: 0, blockedConns: 0, bytes: 0 }; }
  start() {
    this.server = net.createServer((a) => {
      if (this.mode.kind === 'block') { this.stats.blockedConns++; a.destroy(); return; }
      this.stats.conns++; const b = net.connect(this.targetPort, '127.0.0.1'); this.socks.add(a); this.socks.add(b);
      const kill = () => { a.destroy(); b.destroy(); this.socks.delete(a); this.socks.delete(b); };
      const pipe = (src, dst) => src.on('data', (d) => {
        this.stats.bytes += d.length; const m = this.mode;
        if (m.kind === 'block') return kill();
        if (m.kind === 'reset' && Math.random() < m.p) { this.stats.resets++; return kill(); }
        if (m.kind === 'delay') { src.pause(); setTimeout(() => { if (!dst.destroyed) dst.write(d); src.resume(); }, m.ms); } else if (!dst.destroyed) dst.write(d);
      });
      pipe(a, b); pipe(b, a); a.on('error', kill); b.on('error', kill); a.on('close', kill); b.on('close', kill);
    });
    return new Promise((r) => this.server.listen(this.listenPort, '127.0.0.1', r));
  }
  set(mode) { this.mode = mode; if (mode.kind === 'block') for (const s of this.socks) s.destroy(); }
  stop() { for (const s of this.socks) s.destroy(); return new Promise((r) => this.server.close(r)); }
}
module.exports = { LinkProxy };
