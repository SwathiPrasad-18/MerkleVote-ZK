'use strict';
// Enrolment-desk biometric gateway. Two interchangeable back-ends:
//   SimulatedScanner  - deterministic, used in tests/demos (a "finger" is just a string id)
//   R307Scanner       - drives hardware/r307_bridge.py (pyfingerprint); untested without a sensor
// The server never sees a template: only {duplicate, slot}. The enrolment tag is HMAC(serverSecret, slot).
const crypto = require('crypto'); const { execFile } = require('child_process'); const path = require('path');
const tagOf = (secret, slot) => crypto.createHmac('sha256', secret).update('MVZK-bio|' + slot).digest('hex');

class SimulatedScanner {
  constructor() { this.slots = new Map(); this.kind = 'simulated'; }
  async enroll(finger) {
    if (!finger) throw new Error('finger id required (simulated scanner)');
    if (this.slots.has(finger)) return { duplicate: true, slot: this.slots.get(finger) };
    const slot = this.slots.size; this.slots.set(finger, slot); return { duplicate: false, slot };
  }
}
class R307Scanner {
  constructor({ port, python = 'python3', baud = 57600 }) { this.port = port; this.python = python; this.baud = baud; this.kind = 'r307'; }
  enroll() {
    return new Promise((resolve, reject) => execFile(this.python, [path.join(__dirname, 'r307_bridge.py'), '--port', this.port, '--baud', String(this.baud), 'enroll'], { timeout: 120000 }, (err, out) => {
      try { const r = JSON.parse(out); if (!r.ok) return reject(new Error(r.error || 'sensor error')); resolve(r); } catch (e) { reject(new Error(err ? err.message : 'bad sensor output')); }
    }));
  }
}
class BiometricDesk {
  constructor({ scanner, secret }) { this.scanner = scanner; this.secret = secret; }
  // returns {duplicate, bioTag}
  async enroll(finger) { const r = await this.scanner.enroll(finger); return { duplicate: r.duplicate, bioTag: tagOf(this.secret, r.slot) }; }
}
module.exports = { SimulatedScanner, R307Scanner, BiometricDesk, tagOf };
