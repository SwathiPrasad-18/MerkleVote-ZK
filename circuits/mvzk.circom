pragma circom 2.1.6;
include "circomlib/circuits/poseidon.circom";

// Merkle path verifier (binary Poseidon tree)
template MerklePath(depth) {
    signal input leaf;
    signal input sib[depth];
    signal input bit[depth];
    signal output root;
    component h[depth];
    signal cur[depth + 1];
    signal l[depth];
    signal r[depth];
    signal d[depth];
    cur[0] <== leaf;
    for (var i = 0; i < depth; i++) {
        bit[i] * (bit[i] - 1) === 0;
        d[i] <== bit[i] * (sib[i] - cur[i]);
        l[i] <== cur[i] + d[i];            // bit=0: cur ; bit=1: sib
        r[i] <== sib[i] - d[i];            // bit=0: sib ; bit=1: cur
        h[i] = Poseidon(2);
        h[i].inputs[0] <== l[i];
        h[i].inputs[1] <== r[i];
        cur[i + 1] <== h[i].out;
    }
    root <== cur[depth];
}

// MerkleVote-ZK eligibility relation.
// Public: K (certified checkpoint digest), E (election id), N (nullifier), B (ballot digest)
// Private: s, r (credential secret/blinding), R (active-credential root), L (registration-log root),
//          ep (epoch), P (election parameter digest), Merkle path.
template MVZK(depth) {
    signal input K;
    signal input E;
    signal input N;
    signal input B;
    signal input s;
    signal input r;
    signal input R;
    signal input L;
    signal input ep;
    signal input P;
    signal input sib[depth];
    signal input bit[depth];

    // credential commitment (leaf)
    component c = Poseidon(2);
    c.inputs[0] <== s;
    c.inputs[1] <== r;

    // membership in the active-credential root R
    component mp = MerklePath(depth);
    mp.leaf <== c.out;
    for (var i = 0; i < depth; i++) { mp.sib[i] <== sib[i]; mp.bit[i] <== bit[i]; }
    mp.root === R;

    // election parameter digest is bound to election id E
    component pd = Poseidon(2);
    pd.inputs[0] <== E;
    pd.inputs[1] <== P;
    // checkpoint digest K = H(R, L, ep, H(E,P)) -- binds proof to a certified, election-specific checkpoint
    component ck = Poseidon(4);
    ck.inputs[0] <== R;
    ck.inputs[1] <== L;
    ck.inputs[2] <== ep;
    ck.inputs[3] <== pd.out;
    ck.out === K;

    // election-bound nullifier N = H(DOM, s, E)
    component nf = Poseidon(3);
    nf.inputs[0] <== 7731;   // domain separator "MVZK-nullifier"
    nf.inputs[1] <== s;
    nf.inputs[2] <== E;
    nf.out === N;

    // bind ballot digest into the statement (prevents proof malleability w.r.t. B)
    signal Bsq;
    Bsq <== B * B;
}

component main { public [K, E, N, B] } = MVZK(DEPTH);
