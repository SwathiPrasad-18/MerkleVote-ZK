#!/usr/bin/env python3
"""R307/R305 fingerprint-sensor bridge for the MerkleVote-ZK enrolment desk.

The sensor is used ONLY at enrolment, to enforce one-person-one-credential. The on-sensor 1:N search
(`searchTemplate`) detects a person who is already enrolled; the sensor's internal slot number is the only thing
that leaves this script (the server derives an HMAC tag from it). Raw templates/images are never printed or stored
outside the sensor. Voting itself never touches biometrics, so ballots stay anonymous.

NOT TESTED against real hardware in the build environment (no sensor was available) - run `info` first.

usage:  r307_bridge.py --port COM3|/dev/ttyUSB0 [--baud 57600] info|enroll|clear
output: one JSON object on stdout.
"""
import argparse, json, sys

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--port', required=True)
    ap.add_argument('--baud', type=int, default=57600)
    ap.add_argument('--address', type=lambda x: int(x, 0), default=0xFFFFFFFF)
    ap.add_argument('--password', type=lambda x: int(x, 0), default=0x00000000)
    ap.add_argument('command', choices=['info', 'enroll', 'clear'])
    a = ap.parse_args()
    try:
        from pyfingerprint.pyfingerprint import PyFingerprint
    except ImportError:
        print(json.dumps({'ok': False, 'error': 'pyfingerprint not installed (pip install pyfingerprint)'})); return 2
    try:
        f = PyFingerprint(a.port, a.baud, a.address, a.password)
        if not f.verifyPassword():
            print(json.dumps({'ok': False, 'error': 'sensor password rejected'})); return 2
    except Exception as e:
        print(json.dumps({'ok': False, 'error': 'cannot open sensor: %s' % e})); return 2

    if a.command == 'info':
        print(json.dumps({'ok': True, 'stored': f.getTemplateCount(), 'capacity': f.getStorageCapacity()})); return 0
    if a.command == 'clear':
        f.clearDatabase(); print(json.dumps({'ok': True})); return 0

    # enroll: scan, search the library, (if new) scan again, compare, store
    while not f.readImage(): pass
    f.convertImage(0x01)
    pos, score = f.searchTemplate()
    if pos >= 0:
        print(json.dumps({'ok': True, 'duplicate': True, 'slot': pos, 'score': score})); return 0
    sys.stderr.write('Remove finger and place the same finger again...\n')
    import time; time.sleep(2)
    while not f.readImage(): pass
    f.convertImage(0x02)
    if f.compareCharacteristics() == 0:
        print(json.dumps({'ok': False, 'error': 'the two scans do not match'})); return 1
    f.createTemplate(); slot = f.storeTemplate()
    print(json.dumps({'ok': True, 'duplicate': False, 'slot': slot})); return 0

if __name__ == '__main__':
    sys.exit(main())
