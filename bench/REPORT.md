# MerkleVote-ZK measured metrics

Machine: Intel(R) Xeon(R) Processor @ 2.10GHz, 2 cores, Node v22.23.5, linux x64. Generated 2026-11-20T07:06:22.024Z. All timings are medians of repeated runs on one machine; single-threaded WASM prover. Reproduce with `npm run bench`.

## 1. Eligibility proof (Groth16/BN254)
| Depth | Capacity | Constraints | Prove ms (med/min/max) | Verify ms (med) | Proof bytes | zkey MB | wasm MB | valid ok | tampered B rejected |
|---|---|---|---|---|---|---|---|---|---|
| 10 | 1,024 | 7586 | 771.5 / 741.09 / 796.68 | 16.29 | 720 | 3.27 | 2.78 | true | true |
| 14 | 16,384 | 9670 | 1162.6 / 1078.64 / 1290.69 | 14.42 | 722 | 4.55 | 2.79 | true | true |
| 17 | 131,072 | 11233 | 1207.99 / 1152.1 / 1284.52 | 16.18 | 722 | 5.11 | 2.8 | true | true |
| 20 | 1,048,576 | 12796 | 1311.13 / 1290.96 / 1339.41 | 20.57 | 725 | 5.68 | 2.81 | true | true |

## 2. Encrypted ballot cost vs number of candidates
| Candidates | Create ms | Verify ms | Ballot bytes |
|---|---|---|---|
| 2 | 21.3 | 25.42 | 1050 |
| 3 | 29.23 | 41.54 | 1486 |
| 5 | 46.11 | 88.95 | 2358 |
| 10 | 88.93 | 108.44 | 4538 |
| 20 | 175.74 | 207.05 | 8898 |
| 50 | 434.4 | 511.24 | 21978 |

## 3. Dealer-free DKG and threshold decryption
| n | t | DKG ms (all parties, in-process) | Partial decrypt ms | Verify partial ms |
|---|---|---|---|---|
| 3 | 2 | 68.42 | 3.68 | 5.21 |
| 5 | 3 | 292.01 | 5.46 | 7.59 |
| 7 | 4 | 542.71 | 3.06 | 4.19 |
| 10 | 6 | 1902.62 | 3.74 | 4.98 |
| 15 | 8 | 5798.74 | 5.34 | 4.87 |
| 21 | 11 | 15481.4 | 3.74 | 5.15 |

## 4. Tally cost vs number of ballots (3 candidates, 3-of-5)
| Ballots | Aggregate ms | µs / ballot | Partial decrypt (3 trustees) ms | Verify partials ms | Combine + dlog ms | Counts correct |
|---|---|---|---|---|---|---|
| 100 | 1.9 | 19.5 | 40.4 | 56 | 16.9 | true |
| 1000 | 15.8 | 15.8 | 34.5 | 47 | 18.4 | true |
| 5000 | 81.2 | 16.2 | 35 | 48.2 | 33.3 | true |
| 20000 | 303.4 | 15.2 | 33.6 | 47.8 | 84.8 | true |

Aggregation time is pure homomorphic addition of pre-generated ciphertexts; per-ballot proof verification is accounted separately in section 8 (audit), and trustees re-verify every ballot before decrypting.

## 5. Epoch delta vs revocation rate (exact node counts from index sets)
| Depth | Credentials | Revoked % | Revoked | Delta nodes | Delta MB | Full tree MB | Delta / tree % | Voters whose path changes % |
|---|---|---|---|---|---|---|---|---|
| 14 | 16,384 | 0.1 | 16 | 173 | 0.006 | 1.05 | 0.61 | 100 |
| 14 | 16,384 | 1 | 164 | 1,283 | 0.047 | 1.05 | 4.53 | 100 |
| 14 | 16,384 | 5 | 819 | 4,586 | 0.17 | 1.05 | 16.18 | 100 |
| 14 | 16,384 | 10 | 1,638 | 7,659 | 0.283 | 1.05 | 27.03 | 100 |
| 20 | 1,048,576 | 0.1 | 1,049 | 11,653 | 0.431 | 67.11 | 0.64 | 100 |
| 20 | 1,048,576 | 1 | 10,486 | 81,756 | 3.025 | 67.11 | 4.51 | 100 |
| 20 | 1,048,576 | 5 | 52,429 | 291,509 | 10.786 | 67.11 | 16.07 | 100 |
| 20 | 1,048,576 | 10 | 104,858 | 486,958 | 18.017 | 67.11 | 26.85 | 100 |

## 6. RFC 6962 ballot / registration log
| Entries | Root ms | Inclusion proof (hashes / bytes) | Inclusion verify ms | Consistency proof (hashes / bytes) | Consistency verify ms | Valid accepted | Wrong index rejected |
|---|---|---|---|---|---|---|---|
| 1,000 | 6 | 10 / 320 | 0.137 | 9 / 288 | 0.136 | true | true |
| 10,000 | 32.6 | 14 / 448 | 0.049 | 12 / 384 | 0.073 | true | true |
| 100,000 | 353.5 | 17 / 544 | 0.058 | 14 / 448 | 0.449 | true | true |

## 7. Registry operations (depth 14)
| Enrolled | Issue ms (total) | First epoch ms | 1% revocation epoch ms | Delta nodes |
|---|---|---|---|---|
| 200 | 25 | 235 | 4 | 16 |
| 1000 | 79 | 932 | 24 | 31 |
| 4000 | 376 | 3603 | 64 | 89 |

## 8. End-to-end system run (real proofs)
| Metric | Value |
|---|---|
| Voters / revoked | 30 / 3 |
| Ballots accepted / revoked voters blocked | 27 / 3 |
| Tally equals ground truth | true |
| Independent public audit passed | true |
| Epoch publication ms (signed checkpoint + delta) | 22 |
| Client witness sync ms (median) | 23.47 |
| Client ballot + ZK proof ms (median) | 836.22 |
| Board submit ms (4 replicas, each verifies) (median) | 242.59 |
| Ballot message bytes (avg) | 2564 |
| Close + quorum certificate ms | 5 |
| Trustee verification + partial decryption ms | 8251 |
| Public audit ms (total / per ballot) | 1633 / 54.4 |

### Attack battery (7 classes)
| Attack | Outcome |
|---|---|
| doubleVote | duplicate_nullifier |
| ballotSwap | ballot_digest_mismatch |
| wrongElection | wrong_election |
| forgedProof | invalid_eligibility_proof |
| duplicatePerson | rejected |
| staleCheckpointAfterRevocation | stale_or_unknown_checkpoint |
| revokedVoterCanProve | false |

All attacks rejected: **true**

## 9. Anonymity
| Active credentials | Anonymity set (bits) |
|---|---|
| 100 | 6.64 |
| 1,000 | 9.97 |
| 10,000 | 13.29 |
| 1,000,000 | 19.93 |

Nullifier collisions across 3 elections x 2000 credentials: **0** (nullifiers are election-bound; the same credential yields unlinkable nullifiers in different elections). Anonymity set = number of active credentials; revocation of 10% costs 0.15 bits.

## 10. Fault-tolerance model (closed form)
Board: n = 3f+1 replicas, quorum 2f+1; safe and live iff at most f replicas are Byzantine.
| f | Replicas | Quorum | P(compromise) per replica | P(safe and live) |
|---|---|---|---|---|
| 1 | 4 | 3 | 0.01 | 0.999408 |
| 1 | 4 | 3 | 0.05 | 0.985981 |
| 1 | 4 | 3 | 0.1 | 0.9477 |
| 2 | 7 | 5 | 0.01 | 0.999966 |
| 2 | 7 | 5 | 0.05 | 0.996243 |
| 2 | 7 | 5 | 0.1 | 0.974309 |
| 3 | 10 | 7 | 0.01 | 0.999998 |
| 3 | 10 | 7 | 0.05 | 0.998972 |
| 3 | 10 | 7 | 0.1 | 0.987205 |
| 4 | 13 | 9 | 0.01 | 1 |
| 4 | 13 | 9 | 0.05 | 0.999713 |
| 4 | 13 | 9 | 0.1 | 0.99354 |

Trustees (t-of-n): privacy holds iff fewer than t are compromised; tally is live iff at least t are available.
| n | t | P(compromise) per trustee | P(privacy holds) | P(tally live) |
|---|---|---|---|---|
| 5 | 3 | 0.05 | 0.998842 | 0.998842 |
| 5 | 3 | 0.1 | 0.99144 | 0.99144 |
| 7 | 4 | 0.05 | 0.999806 | 0.999806 |
| 7 | 4 | 0.1 | 0.997272 | 0.997272 |
| 10 | 6 | 0.05 | 0.999997 | 0.999936 |
| 10 | 6 | 0.1 | 0.999853 | 0.998365 |
