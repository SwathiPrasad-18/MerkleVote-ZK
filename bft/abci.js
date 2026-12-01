'use strict';
// Minimal CometBFT ABCI 2.0 socket server (v0.38 wire format: uvarint-length-delimited protobuf Request/Response).
// Requests on one connection are answered strictly in order; handlers may be async.
const net = require('net'); const path = require('path'); const pb = require('protobufjs');
const PROTO = path.join(__dirname, 'proto');
const root = new pb.Root();
root.resolvePath = (origin, target) => (target.startsWith('google/') ? path.join(path.dirname(require.resolve('protobufjs')), target) : path.join(PROTO, target));
root.loadSync('tendermint/abci/types.proto');
const Request = root.lookupType('tendermint.abci.Request'); const Response = root.lookupType('tendermint.abci.Response');
const toObj = (m) => Request.toObject(m, { longs: Number, bytes: Buffer, defaults: true, oneofs: true });

function readUvarint(buf, off) { let x = 0, s = 0, i = off; for (;;) { if (i >= buf.length) return null; const b = buf[i++]; x += (b & 0x7f) * 2 ** s; if (b < 0x80) return { value: x, next: i }; s += 7; if (s > 63) throw new Error('varint overflow'); } }
function writeUvarint(n) { const out = []; while (n >= 0x80) { out.push((n % 0x80) | 0x80); n = Math.floor(n / 0x80); } out.push(n); return Buffer.from(out); }

function serve(port, handlers, host = '127.0.0.1') {
  const server = net.createServer((sock) => {
    let buf = Buffer.alloc(0); let chain = Promise.resolve();
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      for (;;) {
        const h = readUvarint(buf, 0); if (!h || buf.length < h.next + h.value) break;
        const msg = toObj(Request.decode(buf.subarray(h.next, h.next + h.value))); buf = buf.subarray(h.next + h.value);
        chain = chain.then(async () => {
          const kind = msg.value; const fn = handlers[kind];
          const res = fn ? await fn(msg[kind] || {}) : {};
          const err = Response.verify({ [kind]: res }); if (err) throw new Error(`bad ${kind} response: ${err}`);
          const body = Response.encode(Response.create({ [kind]: res })).finish();
          if (!sock.destroyed) sock.write(Buffer.concat([writeUvarint(body.length), body]));
        }).catch((e) => { console.error('ABCI handler failure:', e); process.exit(70); }); // fail stop: never answer wrongly
      }
    });
    sock.on('error', () => {});
  });
  return new Promise((r) => server.listen(port, host, () => r(server)));
}
module.exports = { serve };
