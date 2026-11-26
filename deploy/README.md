# MerkleVote-RF pilot deployment (Windows PC + Docker)

This runs a complete MerkleVote-RF election on one computer:

- **4 CometBFT validators**, each with the MerkleVote-RF application. They hold the ballot log and agree on it by Byzantine fault-tolerant consensus. The election keeps working with one validator down.
- **A coordinator** running the registrar desk, checkpoint committee, revocation authorities (5 shares, threshold 3), trustees (5 shares, threshold 3) and the web app over HTTPS.
- **A web app:**
  - voters enrol, vote and verify their own receipt in the browser;
  - registrars approve voters at the desk;
  - anyone can run the public audit.

## Read this first: what the pilot does and does not protect

**It protects against these:**
- A revoked voter cannot vote after the revocation point.
- Nobody can vote twice.
- A ballot cannot be changed or silently dropped without the audit failing.
- A voter's browser verifies its receipt against the validators' signatures, so a lying server cannot fake "your vote was recorded".

**It cannot protect against whoever controls this PC.** Every authority (registrar, revocation authorities, trustees) runs on this one computer. Its administrator could:
- decrypt individual ballots;
- link ballots to voters;
- register fake voters. These would be visible in the published registration log, but cannot be prevented.

Use the pilot only for elections where that risk is acceptable, and tell voters. The setup writes a notice for this.

It also does not provide coercion resistance or receipt-freeness. A voter can prove to someone else how they voted.

The proving keys are generated fresh for this deployment. By default this is a single-operator ceremony; see *Stronger keys* below for how to strengthen it.

## Requirements

- **Computer:** Windows 10 or 11 with **Docker Desktop** using the WSL 2 backend. At least 8 GB RAM and 5 GB free disk.
- **Network:** the PC and the voters' phones or laptops on the **same network** (Wi-Fi or LAN).
- **Browsers:** a recent browser on voter devices (Chrome, Edge, Firefox or Safari).

## 1. Get the code and configure

```powershell
git clone https://github.com/SwathiPrasad-18/MerkleVote-ZK.git
cd MerkleVote-ZK
git checkout research/merkelevote-rf
copy deploy\env.example .env
notepad .env
```

In `.env`, set the following:

- `ELECTION_NAME` and `CANDIDATES`.
- `TLS_HOSTS`: your PC's IPv4 address. Run `ipconfig` and look for "IPv4 Address", for example `192.168.1.50`. Voters will type `https://192.168.1.50:8443`.
  - Give the PC a fixed IP in your router if you can, so the address doesn't change.
- `DEPTH=10` allows up to 1,024 voters. Use 14 for up to 16,384 voters; setup takes longer.

## 2. Build and run the one-time setup

```powershell
docker compose build
docker compose up -d
docker compose logs -f setup
```

The first build downloads Node, CometBFT (checked against its published SHA-256 sums) and the npm packages.

Setup then compiles the circuits and generates this deployment's keys, the election, the validators and the HTTPS certificate. **This takes about 20–40 minutes.** Wait for `[setup] done.`, then press Ctrl+C to stop watching.

Then check that all five services are up:

```powershell
docker compose ps
```

You should see `node0`–`node3` *healthy* and `coordinator` *Up*.

Setup created the folder `pilot-data\`. **It is the election. Back it up and keep it private.**
- `secrets\` holds the authorities' keys.
- `shared\` holds public files.
- `nodes\` holds the validators.
- `coordinator\` holds the registrar's log.

## 3. Before voters arrive

1. **Admin password.** Open `pilot-data\secrets\ADMIN_PASSWORD.txt`, store the password safely, then delete the file.
2. **Publish the notice.** `pilot-data\shared\NOTICE.txt` lists the validator fingerprint, the election manifest and the key hashes. Post it where voters can see it. The web page shows the same fingerprint, and voters should check that it matches.
3. **Open the firewall** for port 8443. Run this in an administrator PowerShell:
   ```powershell
   New-NetFirewallRule -DisplayName "MerkleVote-RF" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow -Profile Private
   ```
4. **HTTPS certificate.** Setup made a private certificate authority, `pilot-data\shared\tls\ca.crt`.
   - **Best:** install it on voter devices.
     - On Windows, double-click it → *Install* → *Trusted Root Certification Authorities*.
     - On Android: *Settings → Security → Install certificate*.
     - On iPhone: send it by AirDrop or email → install the profile → *Settings → General → About → Certificate Trust Settings*.
   - **Simpler but weaker:** voters click past the browser warning. They then rely only on the fingerprint check.
5. **Test with your own phone.** Open `https://<your IP>:8443`, enrol a test voter and approve it. Do not vote with the test voter if you want a clean election. Or run a full rehearsal, then reset (see *Starting a new election*).

## 4. Running the election

| Who | Where | What |
|---|---|---|
| Registrar | `https://<IP>:8443/admin.html` | Sign in. For each voter: check their ID, type the 6-character code shown on their screen and their registration number, then press *Approve*. |
| Voter | `https://<IP>:8443/` | *Enrol*: press *Create my voting credential*, show the code and their ID at the desk, then download the backup. *Vote* (after a checkpoint): choose a candidate and cast. The page then verifies the receipt against the validators. |
| Admin | admin page | **Publish checkpoint** after approving voters. The first one opens voting. Approved voters can vote only after a checkpoint that includes them. Already enrolled voters never need to update anything. |
| Admin | admin page | **Revoke** (registration number + reason). From that exact point in the log, that voter's ballots are refused. A ballot they already cast stays counted. Revocation reveals *whether* that voter voted, not how. |
| Admin | admin page | **Close voting**, then **Audit & compute tally**. Results appear on the *Results* tab. |

**Voters' credentials live in their browser.** If they clear the browser or switch phones, they need the backup file they downloaded. Anyone holding that file can vote as them.

**Phones:** proving takes about 5–20 s on a mid-range phone. Keep the page open until the receipt appears.

## 5. After the election: independent audit

Anyone with Node.js 20+ and a copy of this repository can check the election using only public data:

```bash
npm ci && cd bft && npm ci && cd ..
node deploy/audit-cli.js --url https://<IP>:8443 --trust trust.json --vk-sha256 <from NOTICE> --regvk-sha256 <from NOTICE>
```

`trust.json` is `pilot-data/shared/trust.json`, published with the notice. The auditor:

1. authenticates the log against more than 2/3 of those validators;
2. replays every entry through the public rules;
3. re-verifies every registration proof;
4. checks the trustees' decryption proofs.

It ends with `AUDIT PASSED` or a precise failure reason.

## Operations

- **Status and logs:** `docker compose ps` · `docker compose logs --tail 50 coordinator` · `docker compose logs --tail 50 node0`
- **Restart, or after a PC reboot:** `docker compose up -d`. Validators replay their blocks, and the coordinator replays its log and resubmits anything the chain is missing.
- **One validator fails:** voting continues with 3 of 4. Run `docker compose restart node2` (for example) to bring it back.
- **Backup:** run `docker compose stop`, copy the whole `pilot-data` folder somewhere safe, then `docker compose start`. Restore by copying the folder back.
- **Starting a new election:** run `docker compose down`, delete `pilot-data` (this is irreversible and destroys the old election), then run `docker compose up -d` again.

## Stronger keys (recommended beyond a classroom pilot)

1. **Use a public multi-party phase-1 transcript.**
   1. Download `powersOfTau28_hez_final_15.ptau`, which is listed in the snarkjs README, into `pilot-data\ptau\`.
   2. Set `PTAU_FILE=/ptau/powersOfTau28_hez_final_15.ptau` in `.env`.
   3. Run setup for a new election.
2. **Add phase-2 contributors** before the election. After setup, stop the stack, then for each extra person run:
   ```bash
   npx snarkjs zkey contribute old.zkey new.zkey
   ```
   Do this on their own machine, then replace `pilot-data/keys/*.zkey` and the `*.vk.json` files. Re-publish the key hashes.

   This is not automated yet.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Phone can't open the page | Same Wi-Fi? Firewall rule added? Use the IP from `ipconfig`, with `https://` and `:8443`. |
| Browser warns about the certificate | Install `ca.crt` (step 3.4). If you changed IP, put the new IP in `TLS_HOSTS` and run a new election setup. |
| "your credential is not in the latest checkpoint yet" | The admin must press *Publish checkpoint* after approving. |
| Setup failed | Run `docker compose logs setup`. The usual cause is too little memory: give Docker Desktop at least 6 GB in *Settings → Resources*. |
| `node_unreachable` in coordinator logs at start | Normal for the first seconds while validators start. |

## What was tested, and what was not

**Tested (in a Linux Docker engine, 26 Nov 2026):**
- The full stack started with `docker compose`.
- An automated end-to-end run using the real browser bundle (`deploy/test/e2e.js`):
  - 7 voters enrolled through the desk flow;
  - 2 checkpoints published;
  - 5 accepted ballots, each with a receipt verified against the validators;
  - a double vote refused;
  - a voter refused after their revocation;
  - a ballot cast before revocation kept counted;
  - late enrolment worked;
  - close, tally and the server audit all passed, and the independent auditor CLI printed `AUDIT PASSED`.
- The same run with **one validator stopped**.
- A restart of all containers mid-election, with the state recovered.

**Not tested by the developer:**
- the shipped `Dockerfile` download steps;
- Docker Desktop on Windows;
- real phone browsers.

The test environment had no access to Docker Hub or browser downloads, so it used an equivalent image built from the same files. The first run on your PC is the first real test of these. Please report any error output.
