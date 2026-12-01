'use strict';
// MerkleVote-RF domain-separation tags: DOM_x = SHA-256("MVRF/v1/" + label) mod p (BN254 scalar field).
// circuits/rf/constants.circom is generated from this file by scripts/setup_rf.js; never edit it by hand.
const crypto = require('crypto');
const P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const tag = (label) => BigInt('0x' + crypto.createHash('sha256').update('MVRF/v1/' + label).digest('hex')) % P;
const DOM = { LEAF: tag('leaf'), NUL: tag('nullifier'), ESC: tag('escrow-mask'), CKPT: tag('checkpoint'), PARAM: tag('param') };
const RHO_BITS = 250; // escrow randomness is < 2^250 < BabyJubJub subgroup order
module.exports = { P, DOM, RHO_BITS, tag };
