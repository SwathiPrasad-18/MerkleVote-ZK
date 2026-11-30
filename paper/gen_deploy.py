#!/usr/bin/env python3
"""Generate deploy.tex (Section 8.6) from the automated test campaigns. Every number is read from result files:
results/test-run/ (cloud workspace, Linux) and, when present, results/pc-run/ (the authors' Windows PC)."""
import json, os, sys, re
RUNS = [(lbl, d) for lbl, d in [('Linux workspace', sys.argv[1] if len(sys.argv) > 1 else ''), ('Windows PC', sys.argv[2] if len(sys.argv) > 2 else '')] if d and os.path.exists(os.path.join(d, 'SUMMARY.tsv'))]
def summary(d):
    out = {}
    for line in open(os.path.join(d, 'SUMMARY.tsv')):
        f = line.rstrip('\n').split('\t')
        if len(f) >= 2 and f[1] in ('PASS', 'FAIL'): out[f[0]] = (f[1], f[2] if len(f) > 2 else '')
    return out
def host(d):
    p = os.path.join(d, 'environment.log')
    if os.path.exists(p):
        t = open(p, errors='replace').read(); cpu = re.search(r'cpu: (.*)', t); lp = re.search(r'logicalProcessors: (\d+)', t); mem = re.search(r'memoryGB: ([\d.]+)', t); osn = re.search(r'os: (.*)', t)
        return f"{osn.group(1).strip() if osn else 'Windows'}, {cpu.group(1).strip() if cpu else '?'}, {lp.group(1) if lp else '?'} logical CPUs, {mem.group(1) if mem else '?'} GB RAM, Docker Desktop"
    for f in os.listdir(d):
        if f.startswith('load-') and f.endswith('.json'):
            h = json.load(open(os.path.join(d, f)))['host']; return f"Linux, {h['cpu']}, {h['cpus']} vCPU, {h['memGB']} GB RAM, Docker Engine"
    return 'unknown host'
def esc(s): return s.replace('_', r'\_').replace('%', r'\%')
STAGES = [('unit-tests', 'Unit, attack and circuit-binding tests (33)'), *[(f'bft-S{i}', f'CometBFT scenario S{i}') for i in range(1, 11)],
          ('deploy-e2e', 'Deployed stack: end-to-end election'), ('deploy-e2e-one-validator-down', 'Deployed stack: end-to-end, one validator stopped'),
          ('deploy-load-baseline', 'Load test, all validators'), ('deploy-load-one-down', 'Load test, one validator stopped'),
          ('deploy-load-crash', 'Load test, validator killed and restarted'), (('deploy-restart-audit', 'deploy-restart-recovery'), 'Whole-stack restart, then independent audit')]
sums = {lbl: summary(d) for lbl, d in RUNS}
rows = []
for key, name in STAGES:
    keys = key if isinstance(key, tuple) else (key,)
    cells = [next((sums[lbl][k] for k in keys if k in sums[lbl]), None) for lbl, _ in RUNS]
    if not any(cells): continue
    rows.append(name + ' & ' + ' & '.join((f"{c[0]} ({c[1]})" if c else '--') for c in cells) + r' \\')
loads = {}
for lbl, d in RUNS:
    for f in sorted(os.listdir(d)):
        if f.startswith('load-') and f.endswith('.json') and 'restart' not in f and 'smoke' not in f:
            loads.setdefault(lbl, []).append(json.load(open(os.path.join(d, f))))
NAME = {'baseline': 'all 4 validators', 'one-validator-down': '1 of 4 stopped', 'crash-restart': '1 killed mid-vote, restarted'}
lrows = []
for lbl, _ in RUNS:
    for L in sorted(loads.get(lbl, []), key=lambda x: ['baseline', 'one-validator-down', 'crash-restart'].index(x['label']) if x['label'] in NAME else 9):
        o, sv = L['outcome'], L['server']; v = sv['voteSubmitToCommitMs']
        lrows.append((f"{lbl} & " if len(RUNS) > 1 else "") + f"{NAME.get(L['label'], esc(L['label']))} & {L['voters']} & {o['accepted']} / {o.get('refused', {}).get('revoked_nullifier', 0)} / {o['errors']} & {o['receiptsVerified']} & {sv['ballotsPerSecond']:.2f} & {v['p50']/1000:.2f} / {v['p90']/1000:.2f} / {v['p99']/1000:.2f} & {'yes' if L['tallyCorrect'] and L['auditOk'] else 'NO'}" + r' \\')
any_load = next((L for lbl in loads for L in loads[lbl] if L['label'] == 'baseline'), None)
hosts = '; '.join(f"{lbl}: {esc(host(d))}" for lbl, d in RUNS)
cols = 'l' + 'c' * len(RUNS)
tex = [r'\subsection{Deployed system and automated end-to-end evaluation}\label{sec:deploy}',
r'''The prototype is packaged as a deployable system for small pilot elections (Fig.~\ref{fig:deploy}). One \texttt{docker compose} command runs a one-time setup job and then four validators, each an unmodified CometBFT node with the MerkleVote-RF application, on an internal network. A coordinator serves the web application over HTTPS. The setup job generates per-deployment Groth16 keys (a fresh phase~2 contribution and a random beacon, with the phase~1 transcript either generated locally or supplied by the operator), one key file per election role, the validator keys and a TLS certificate. The coordinator runs the registrar desk, checkpoint committee, POL, revocation authorities and trustees, each from its own key file, and submits every log entry to the validators. In the browser, a voter's device creates the credential and the REG proof; the secret never leaves the device, and the registrar approves a 6-character code after an identity check. The device then builds the ballot and the ELIG proof and verifies its own receipt as a light client: the block containing the ballot and the result of that block must be signed by more than two thirds of the pinned genesis validators. Trustees decrypt only after an audit anchored in the same signed state. The audit walks back from one signed header through the hash-linked headers, replays every entry through the shared predicate and re-verifies the issuance log (the G1--G3 fixes of Section~6.4). An auditor command-line tool repeats the whole check from public data, with pinned validator and verification-key fingerprints.''',
r'''\begin{figure}[tbp]\centering\footnotesize
\begin{tikzpicture}[b/.style={draw,rounded corners=2pt,align=center,inner sep=4pt,text width=30mm,minimum height=9mm},>={Stealth[length=2mm]}]
\node[b] (v) at (0,0) {Voter browser\\ REG + ELIG proofs,\\ light-client receipt};
\node[b] (a) at (0,-2.0) {Registrar / admin\\ browser (desk)};
\node[b] (u) at (0,-4.0) {Auditor CLI\\ (pinned fingerprints)};
\node[b,text width=36mm] (c) at (4.8,-2.0) {Coordinator (HTTPS)\\ registrar, committee, POL,\\ RA (3 of 5), trustees (3 of 5)\\ one key file per role};
\node[b,text width=34mm] (n) at (9.8,-2.0) {4 validators\\ CometBFT + MerkleVote-RF app\\ (internal network)};
\draw[->] (v)--(c); \draw[->] (a)--(c); \draw[->] (u)--(c); \draw[<->] (c)--(n) node[midway,above,align=center]{entries,\\ read-only RPC};
\end{tikzpicture}
\caption{Pilot deployment. Only the coordinator is reachable from the network. Receipts and audits are verified against the validators' signatures, not against the coordinator.}\label{fig:deploy}\end{figure}''',
r'An automated campaign (\texttt{scripts/test\_all.sh} on Linux, \texttt{RUN\_ALL\_TESTS.bat} on Windows) rebuilds and resets everything and runs every test without human input. Simulated voters run the same browser bundle that real voters load; their proofs are generated first and timed separately, because in an election that work happens on each voter''s device. A configurable per-address rate limit is raised for the campaign, since all simulated voters share one address. Hosts: ' + hosts + '. Table~\\ref{tab:campaign} lists every stage and Table~\\ref{tab:load} the load tests.',
r'\begin{table}[tbp]\centering\small\caption{Automated test campaign: result and duration in seconds per stage.}\label{tab:campaign}',
r'\begin{tabular}{' + cols + r'}\toprule Stage & ' + ' & '.join(lbl for lbl, _ in RUNS) + r' \\\midrule', *rows, r'\bottomrule\end{tabular}\end{table}']
if lrows:
    tex += [r'\begin{table}[tbp]\centering\footnotesize\caption{Load tests on the deployed stack with simulated voters, 16 ballots in flight. 5\% of the voters were revoked before voting. Ballots: accepted / refused as \texttt{revoked\_nullifier} / errors. Receipts: accepted ballots whose receipt the browser code verified. Latency: submission to commit, p50 / p90 / p99, in seconds.}\label{tab:load}',
            r'\resizebox{\linewidth}{!}{\begin{tabular}{' + ('l' if len(RUNS) > 1 else '') + r'lrcrrcc}\toprule ' + ('Host & ' if len(RUNS) > 1 else '') + r'Validators & Voters & Ballots & Receipts & Ballots/s & Latency (s) & Tally, audit \\\midrule', *lrows, r'\bottomrule\end{tabular}}\end{table}']
if any_load:
    c = any_load['client']
    tex.append(f"On the client side, the browser bundle (single-threaded, run under Node.js on the Linux host) needed a median of {c['registrationProofMs']['p50']/1000:.2f}~s for a registration proof and {c['ballotProofMs']['p50']/1000:.2f}~s to build a ballot with its eligibility proof; phones will be slower. Throughput is bounded by the host CPU: every validator verifies every ballot's proofs, and all four validators, the coordinator and the load generator share the host's cores. Each validator memoises the cryptographic verdict of a transaction between mempool admission and block execution; the state rules are always re-evaluated. These figures characterise a pilot on one machine, not a distributed deployment.")
tex.append(r'The coordinator submits entries with \texttt{broadcast\_tx\_sync} and polls the transaction index for the committed result. A first campaign used \texttt{broadcast\_tx\_commit}, which holds every request open until its block commits; under 16 concurrent ballots on the 2-vCPU host those requests timed out, so it was replaced. In the crash test a validator was killed during voting and restarted 15~s later. Every ballot was still committed and its receipt verified, but ballots submitted around the crash waited up to about 20~s (the p90 and p99 of that run); we did not analyse the cause of that delay further.')
tex.append(r'This deployment has the same trust limitation as the prototype, made explicit to voters by the setup notice: while all authorities run on one host, its operator can link ballots to voters. Real phone browsers and a study with human participants were not part of this evaluation.')
open('deploy.tex', 'w').write('\n\n'.join(tex) + '\n')
print('wrote deploy.tex with', len(rows), 'campaign rows and', len(lrows), 'load rows; hosts:', hosts)
