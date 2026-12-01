pragma circom 2.1.6;
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/escalarmulfix.circom";
include "circomlib/circuits/escalarmulany.circom";
include "constants.circom";

// MerkleVote-RF registration relation (REG): the escrow (U, ct) encrypts the election nullifier of the credential
// committed in c, under the revocation authorities' BabyJubJub key PK (hashed ElGamal with a Poseidon mask).
// Public:  E, c, Ux, Uy, ct, PKx, PKy        Private: s, r, rho
// Checked OFF-circuit by the registrar (public values): PK in the prime-order subgroup and equal to the manifest key;
// U != identity. In-circuit: rho < 2^250 (so rho < subgroup order and U = rho*B8 is in the subgroup).
template MVRFReg() {
    signal input E; signal input c; signal input Ux; signal input Uy; signal input ct; signal input PKx; signal input PKy;
    signal input s; signal input r; signal input rho;

    component leaf = Poseidon(3);
    leaf.inputs[0] <== DOM_LEAF(); leaf.inputs[1] <== s; leaf.inputs[2] <== r;
    leaf.out === c;

    component nf = Poseidon(3);
    nf.inputs[0] <== DOM_NUL(); nf.inputs[1] <== s; nf.inputs[2] <== E;

    component bits = Num2Bits(250);
    bits.in <== rho;

    var BASE8[2] = [
        5299619240641551281634865583518297030282874472190772894086521144482721001553,
        16950150798460657717958625567821834550301663161624707787222815936182638968203
    ];
    component mU = EscalarMulFix(250, BASE8);
    for (var i = 0; i < 250; i++) mU.e[i] <== bits.out[i];
    mU.out[0] === Ux; mU.out[1] === Uy;

    component mZ = EscalarMulAny(250);
    for (var i = 0; i < 250; i++) mZ.e[i] <== bits.out[i];
    mZ.p[0] <== PKx; mZ.p[1] <== PKy;

    component mask = Poseidon(5);
    mask.inputs[0] <== DOM_ESC(); mask.inputs[1] <== mZ.out[0]; mask.inputs[2] <== mZ.out[1];
    mask.inputs[3] <== E; mask.inputs[4] <== c;
    ct === nf.out + mask.out;
}
component main { public [E, c, Ux, Uy, ct, PKx, PKy] } = MVRFReg();
