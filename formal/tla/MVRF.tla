---------------------------- MODULE MVRF ----------------------------
(***************************************************************************)
(* MerkleVote-RF ordering model (abstract; no cryptography).              *)
(* One ballot log L shared by three revocation designs, selected by MODE: *)
(*   "B0"  baseline: revocation removes the voter in the next checkpoint; *)
(*         ballots must use the CURRENT checkpoint (freeze policy).       *)
(*   "SEM" Semaphore-style: removal in the next checkpoint, ballots may   *)
(*         use any of the last W+1 checkpoints (root-history window).     *)
(*   "ESC" MerkleVote-RF: checkpoints are monotone; revocation is an      *)
(*         ordered "rev" entry for the next request in the RA's CRL;      *)
(*         close requires every CRL request to be activated.              *)
(* Cryptographic soundness is ASSUMED: nobody forges checkpoints, ballots *)
(* for unregistered voters, or CRL requests. A corrupt board (CORRUPT)    *)
(* may append any entry without validation; the auditor replays ValidAt.  *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Voters, MaxCkpt, MaxLog, W, MODE, CORRUPT

VARIABLES L,        \* the finalised ballot log (sequence of entries)
          reg,      \* registered voters
          req,      \* voters whose revocation has been requested
          crl,      \* RA's credential revocation log (sequence of voters), ESC only
          wit       \* wit[v] = ordinal of the checkpoint v took its witness from (0 = none); taken once, never refreshed

vars == <<L, reg, req, crl, wit>>

\* ---- derived views of a prefix L[1..p-1]
Idx(S)          == 1..Len(S)
Before(S, p)    == {i \in Idx(S) : i < p}
CkptPos(S, p)   == {i \in Before(S, p) : S[i].t = "ckpt"}
NCk(S, p)       == Cardinality(CkptPos(S, p))
\* members of the k-th checkpoint in S
CkPosK(S, k)    == CHOOSE i \in Idx(S) : S[i].t = "ckpt" /\ Cardinality({j \in Idx(S) : j <= i /\ S[j].t = "ckpt"}) = k
Members(S, k)   == S[CkPosK(S, k)].m
RevBefore(S, p) == {S[i].v : i \in {j \in Before(S, p) : S[j].t = "rev"}}
NRev(S, p)      == Cardinality({j \in Before(S, p) : S[j].t = "rev"})
UsedBefore(S, p)== {S[i].v : i \in {j \in Before(S, p) : S[j].t = "ballot"}}
ClosedBefore(S, p) == \E i \in Before(S, p) : S[i].t = "close"

\* ---- the shared acceptance predicate (board replicas and auditor run the same function)
ValidAt(S, p) ==
  LET e == S[p] IN
  /\ ~ClosedBefore(S, p)
  /\ CASE e.t = "ckpt"   -> TRUE      \* signed by the registry committee (assumed honest content)
       [] e.t = "rev"    -> MODE = "ESC" /\ NRev(S, p) < Len(crl) /\ e.v = crl[NRev(S, p) + 1]
       [] e.t = "ballot" -> /\ e.k \in 1..NCk(S, p)
                            /\ e.v \in Members(S, e.k)
                            /\ e.v \notin UsedBefore(S, p)
                            /\ CASE MODE = "B0"  -> e.k = NCk(S, p)
                                 [] MODE = "SEM" -> e.k + W >= NCk(S, p)
                                 [] OTHER        -> e.v \notin RevBefore(S, p)
       [] e.t = "close"  -> MODE # "ESC" \/ NRev(S, p) = Len(crl)
       [] OTHER          -> FALSE

Audit(S) == \A p \in Idx(S) : ValidAt(S, p)
Closed   == \E i \in Idx(L) : L[i].t = "close"

\* ---- semantic properties, stated independently of ValidAt
\* Position at which v's revocation takes effect: ESC = its rev entry; B0/SEM = first checkpoint that drops v.
Drops(S, v)   == {i \in Idx(S) : \/ S[i].t = "rev" /\ S[i].v = v
                                 \/ S[i].t = "ckpt" /\ v \notin S[i].m /\ \E j \in Idx(S) : j < i /\ S[j].t = "ckpt" /\ v \in S[j].m}
RLA(S)        == \A v \in Voters : \A p \in Idx(S) :
                   (S[p].t = "ballot" /\ S[p].v = v) => \A d \in Drops(S, v) : p < d
Unique(S)     == \A i, j \in Idx(S) : (S[i].t = "ballot" /\ S[j].t = "ballot" /\ S[i].v = S[j].v) => i = j
CloseComplete(S) == MODE = "ESC" =>
                   \A i \in Idx(S) : S[i].t = "close" => \A n \in 1..Len(crl) : \E j \in Idx(S) : j < i /\ S[j].t = "rev" /\ S[j].v = crl[n]

\* ---- actions
Init == L = << >> /\ reg = {} /\ req = {} /\ crl = << >> /\ wit = [v \in Voters |-> 0]

Register(v) == ~Closed /\ v \notin reg /\ reg' = reg \cup {v} /\ UNCHANGED <<L, req, crl, wit>>

Checkpoint == /\ ~Closed /\ NCk(L, Len(L) + 1) < MaxCkpt
              /\ LET m == IF MODE = "ESC" THEN reg ELSE reg \ req IN
                 L' = Append(L, [t |-> "ckpt", m |-> m])
              /\ UNCHANGED <<reg, req, crl, wit>>

RequestRevoke(v) == /\ ~Closed /\ v \in reg /\ v \notin req
                    /\ req' = req \cup {v}
                    /\ crl' = IF MODE = "ESC" THEN Append(crl, v) ELSE crl
                    /\ UNCHANGED <<L, reg, wit>>

\* A voter takes its witness ONCE, from the latest checkpoint containing it, and never refreshes (offline voter).
Sync(v) == /\ wit[v] = 0 /\ NCk(L, Len(L) + 1) > 0
           /\ v \in Members(L, NCk(L, Len(L) + 1))
           /\ wit' = [wit EXCEPT ![v] = NCk(L, Len(L) + 1)]
           /\ UNCHANGED <<L, reg, req, crl>>

HonestAppend(e) == LET S == Append(L, e) IN ValidAt(S, Len(S)) /\ L' = S /\ UNCHANGED <<reg, req, crl, wit>>

Vote(v)      == wit[v] > 0 /\ HonestAppend([t |-> "ballot", v |-> v, k |-> wit[v]])
ActivateRev  == MODE = "ESC" /\ NRev(L, Len(L) + 1) < Len(crl) /\ HonestAppend([t |-> "rev", v |-> crl[NRev(L, Len(L) + 1) + 1]])
Close        == HonestAppend([t |-> "close"])

\* Corrupt board quorum: appends anything a voter or authority could have produced, WITHOUT validation.
AdvEntries == {[t |-> "ballot", v |-> v, k |-> k] : v \in Voters, k \in 1..MaxCkpt} \cup {[t |-> "rev", v |-> v] : v \in Voters} \cup {[t |-> "close"]}
AdvAppend == CORRUPT /\ \E e \in AdvEntries : L' = Append(L, e) /\ UNCHANGED <<reg, req, crl, wit>>

Next == \/ \E v \in Voters : Register(v) \/ RequestRevoke(v) \/ Sync(v) \/ Vote(v)
        \/ Checkpoint \/ ActivateRev \/ Close \/ AdvAppend

Spec == Init /\ [][Next]_vars

\* ---- invariants
\* (1) Honest board: the log always passes audit and satisfies RLA and uniqueness.
HonestSafety  == ~CORRUPT => (Audit(L) /\ RLA(L) /\ Unique(L) /\ CloseComplete(L))
\* (2) Audit soundness: whatever a corrupt board appends, a log that PASSES audit satisfies the semantic properties.
AuditSound    == Audit(L) => (RLA(L) /\ Unique(L) /\ CloseComplete(L))
\* (3) Witness-freeness: a registered, never-revoked voter holding its one-time witness can always still vote.
WitnessFree   == \A v \in Voters :
                   (wit[v] > 0 /\ v \notin req /\ v \notin UsedBefore(L, Len(L) + 1) /\ ~Closed /\ Audit(L))
                     => ValidAt(Append(L, [t |-> "ballot", v |-> v, k |-> wit[v]]), Len(L) + 1)


\* ---- reachability (vacuity) checks: each MUST be violated, proving the scenario is reachable
NotRevThenBallot == ~(\E i, j \in Idx(L) : i < j /\ L[i].t = "rev" /\ L[j].t = "ballot")
NotOldWitnessVote == ~(\E p \in Idx(L) : L[p].t = "ballot" /\ L[p].k < NCk(L, p) /\ \E q \in Idx(L) : q < p /\ L[q].t = "rev")
NotClosedWithRev == ~(Closed /\ Len(crl) > 0)

StateBound == Len(L) <= MaxLog
=============================================================================
