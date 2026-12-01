pragma circom 2.1.6;
include "circomlib/circuits/poseidon.circom";
include "constants.circom";

// MerkleVote-RF eligibility relation (ELIG v2).
// Public:  K (activated issuance checkpoint digest), E (election id), N (election nullifier), B (ballot digest)
// Private: s, r (credential), R (issuance-tree root), L (issuance-log root as field element), h (checkpoint epoch),
//          P (election parameter digest), Merkle path.
// B is bound only as a public input: Groth16 verification includes it through IC[4]; no dummy constraint is used.
// The test suite checks that changing B invalidates the proof.
template MerklePath(depth) {
    signal input leaf; signal input sib[depth]; signal input bit[depth]; signal output root;
    component h[depth]; signal cur[depth + 1]; signal d[depth];
    cur[0] <== leaf;
    for (var i = 0; i < depth; i++) {
        bit[i] * (bit[i] - 1) === 0;
        d[i] <== bit[i] * (sib[i] - cur[i]);
        h[i] = Poseidon(2);
        h[i].inputs[0] <== cur[i] + d[i];
        h[i].inputs[1] <== sib[i] - d[i];
        cur[i + 1] <== h[i].out;
    }
    root <== cur[depth];
}

template MVRFElig(depth) {
    signal input K; signal input E; signal input N; signal input B;
    signal input s; signal input r; signal input R; signal input L; signal input h; signal input P;
    signal input sib[depth]; signal input bit[depth];

    component leaf = Poseidon(3);
    leaf.inputs[0] <== DOM_LEAF(); leaf.inputs[1] <== s; leaf.inputs[2] <== r;

    component mp = MerklePath(depth);
    mp.leaf <== leaf.out;
    for (var i = 0; i < depth; i++) { mp.sib[i] <== sib[i]; mp.bit[i] <== bit[i]; }
    mp.root === R;

    component pd = Poseidon(3);
    pd.inputs[0] <== DOM_PARAM(); pd.inputs[1] <== E; pd.inputs[2] <== P;
    component ck = Poseidon(5);
    ck.inputs[0] <== DOM_CKPT(); ck.inputs[1] <== R; ck.inputs[2] <== L; ck.inputs[3] <== h; ck.inputs[4] <== pd.out;
    ck.out === K;

    component nf = Poseidon(3);
    nf.inputs[0] <== DOM_NUL(); nf.inputs[1] <== s; nf.inputs[2] <== E;
    nf.out === N;
}
component main { public [K, E, N, B] } = MVRFElig(DEPTH);
