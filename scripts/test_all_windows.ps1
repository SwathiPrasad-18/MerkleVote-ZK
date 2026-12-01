# MerkleVote-RF: full automated test campaign on a Windows PC with Docker Desktop.
# Start it by double-clicking RUN_ALL_TESTS.bat in the repository root. Nothing else is needed (Node runs inside Docker).
# It uses a SEPARATE test election (folder pilot-data-test, Docker project merklevote-rf-test, port 8543), so a real
# election in pilot-data is never touched. Results: results\pc-run\  (SUMMARY.tsv, one .log per stage, JSON results).
param([int]$Voters = 200, [switch]$SkipBft, [switch]$SkipBuild)
$ErrorActionPreference = 'Continue'
$Root = Split-Path $PSScriptRoot -Parent; Set-Location $Root
$Out = Join-Path $Root 'results\pc-run'; New-Item -ItemType Directory -Force $Out | Out-Null
$Sum = Join-Path $Out 'SUMMARY.tsv'; Set-Content -Path $Sum -Value "stage`tresult`tseconds" -Encoding Ascii
Remove-Item -ErrorAction SilentlyContinue (Join-Path $Out 'DONE.txt')
$env:COMPOSE_PROJECT_NAME = 'merklevote-rf-test'; $env:PILOT_DATA = './pilot-data-test'; $env:HTTPS_PORT = '8543'
$env:RATE_LIMIT = '1000000'   # simulated voters share one IP; the real default (120 per 10 s) stays in docker-compose.yml
$env:ELECTION_NAME = 'PC test run'; $env:CANDIDATES = 'Alice,Bob,Carol'; $env:DEPTH = '10'; $env:ADMIN_PASSWORD = ''
$PD = Join-Path $Root 'pilot-data-test'

function Note($msg) { $line = "[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $msg; Write-Host $line; Add-Content -Path (Join-Path $Out 'progress.log') -Value $line -Encoding Ascii }
# Run a command line through cmd so its output lands in the log as plain bytes; record PASS/FAIL and duration.
function Stage($name, $cmdline) {
  Note "START $name"; $t0 = Get-Date; $log = Join-Path $Out "$name.log"
  cmd /c "$cmdline > `"$log`" 2>&1"; $rc = $LASTEXITCODE
  $secs = [int]((Get-Date) - $t0).TotalSeconds; $res = $(if ($rc -eq 0) { 'PASS' } else { 'FAIL' })
  Add-Content -Path $Sum -Value "$name`t$res`t$secs" -Encoding Ascii; Note "$res $name ($secs s)"; return ($rc -eq 0)
}
function DC($args_) { cmd /c "docker compose $args_ >nul 2>&1" }
function WaitCoordinator() {
  for ($k = 0; $k -lt 90; $k++) { $l = cmd /c "docker compose logs coordinator 2>&1"; if ($l -match 'chain resync: \{"ok":true') { return $true }; Start-Sleep 2 }
  Note 'coordinator did not reach the validators'; return $false
}
function ResetElection() {
  DC 'down'
  foreach ($i in 0..3) { cmd /c "docker run --rm -v `"$PD\nodes\node$i`:/data/node`" --entrypoint cometbft merklevote-rf:latest unsafe-reset-all --home /data/node >nul 2>&1" }
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $PD 'coordinator')
  DC 'up -d --no-build'; return (WaitCoordinator)
}
function Tester($cmd) { return "docker compose --profile test run --rm tester $cmd" }

Note "MerkleVote-RF Windows test campaign; voters=$Voters; output $Out"
cmd /c "docker info >nul 2>&1"; if ($LASTEXITCODE -ne 0) { Note 'Docker Desktop is not running. Start it, wait for "Engine running", then run this again.'; Set-Content (Join-Path $Out 'DONE.txt') 'failed: docker not running'; exit 1 }
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1; $cs = Get-CimInstance Win32_ComputerSystem; $os = Get-CimInstance Win32_OperatingSystem
@("os: $($os.Caption) $($os.Version)", "cpu: $($cpu.Name)", "logicalProcessors: $($cs.NumberOfLogicalProcessors)", ("memoryGB: {0:N1}" -f ($cs.TotalPhysicalMemory / 1GB))) | Set-Content (Join-Path $Out 'environment.log') -Encoding Ascii
cmd /c "docker version >> `"$Out\environment.log`" 2>&1 & docker compose version >> `"$Out\environment.log`" 2>&1"
# ---------------------------------------------------------------- 1. build the image (downloads Node, CometBFT, npm packages)
if (-not $SkipBuild) { if (-not (Stage 'build' 'docker compose build')) { Note 'BUILD FAILED: see results\pc-run\build.log'; Set-Content (Join-Path $Out 'DONE.txt') 'failed at build'; exit 1 } }
# ---------------------------------------------------------------- 2. one-time setup of the test election (20-40 min)
if (-not (Test-Path (Join-Path $PD 'secrets\admin.json'))) {
  DC 'up -d --no-build'; Note 'setup running (compiles circuits, generates keys; 20-40 minutes)...'
  for ($k = 0; $k -lt 360; $k++) { $st = cmd /c "docker compose ps -a setup --format {{.State}} 2>&1"; if ($st -match 'exited') { break }; Start-Sleep 10 }
  cmd /c "docker compose logs setup > `"$Out\setup.log`" 2>&1"
  $ok = (Get-Content (Join-Path $Out 'setup.log') -Raw) -match '\[setup\] done'
  Add-Content -Path $Sum -Value ("setup`t{0}`t-" -f $(if ($ok) { 'PASS' } else { 'FAIL' })) -Encoding Ascii; Note "setup $(if ($ok) { 'PASS' } else { 'FAIL' })"
  if (-not $ok) { Set-Content (Join-Path $Out 'DONE.txt') 'failed at setup'; exit 1 }
}
DC 'down'
# ---------------------------------------------------------------- 3. unit, attack and circuit-binding tests (in a container)
Stage 'unit-tests' "docker run --rm -v `"$Root\build:/app/build`" merklevote-rf:latest npm test" | Out-Null
# ---------------------------------------------------------------- 4. CometBFT network scenarios S1-S10 (each a fresh 4-validator network)
if (-not $SkipBft) {
  foreach ($s in 'S1','S2','S3','S4','S5','S6','S7','S8','S9','S10') {
    Stage "bft-$s" "docker run --rm -e CMT_BIN=cometbft -v `"$Root\build:/app/build`" -v `"$Root\results:/app/results`" merklevote-rf:latest bash -c `"node bft/experiments.js $s results/pc-run/bft && node scripts/check_bft.js results/pc-run/bft/$s.json`"" | Out-Null
  }
}
# ---------------------------------------------------------------- 5. the deployed stack (docker compose)
$pw = (Get-Content (Join-Path $PD 'secrets\ADMIN_PASSWORD.txt') -Raw).Trim()
$e2e = Tester "node deploy/test/e2e.js --url https://coordinator:8443 --password $pw --keys /pd/keys --shared /pd/shared"
$load = { param($n, $label, $extra) Tester "node deploy/test/load.js --url https://coordinator:8443 --password $pw --keys /pd/keys --voters $n --concurrency 16 --label $label --out results/pc-run/load-$label.json $extra" }
if (ResetElection) { Stage 'deploy-e2e' $e2e | Out-Null }
if (ResetElection) { DC 'stop node3'; Stage 'deploy-e2e-one-validator-down' $e2e | Out-Null }
if (ResetElection) { Stage 'deploy-load-baseline' (& $load $Voters 'baseline' '') | Out-Null }
if (ResetElection) { DC 'stop node3'; Stage 'deploy-load-one-down' (& $load $Voters 'one-validator-down' '') | Out-Null }
# crash test: kill validator node1 as soon as voting starts, restart it 15 s later
if (ResetElection) {
  $sig = Join-Path $Root 'results\pc-run\voting-started.txt'; Remove-Item -ErrorAction SilentlyContinue $sig
  $cl = (& $load ([int]($Voters / 2)) 'crash-restart' '--signal-file results/pc-run/voting-started.txt')
  Note 'START deploy-load-crash'; $t0 = Get-Date
  $p = Start-Process -FilePath cmd -ArgumentList "/c $cl > `"$Out\deploy-load-crash.log`" 2>&1" -NoNewWindow -PassThru
  while (-not $p.HasExited -and -not (Test-Path $sig)) { Start-Sleep 2 }
  if (Test-Path $sig) { Start-Sleep 4; Note 'killing validator node1'; DC 'kill node1'; Start-Sleep 15; DC 'start node1'; Note 'node1 restarted' }
  $p.WaitForExit(); $rc = $p.ExitCode; $secs = [int]((Get-Date) - $t0).TotalSeconds
  Add-Content -Path $Sum -Value ("deploy-load-crash`t{0}`t$secs" -f $(if ($rc -eq 0) { 'PASS' } else { 'FAIL' })) -Encoding Ascii; Note "deploy-load-crash rc=$rc"
}
# whole-stack restart after an election, then the independent audit
if (ResetElection) {
  Stage 'deploy-restart-pre' (& $load 20 'restart-pre' '') | Out-Null
  DC 'restart'; WaitCoordinator | Out-Null; Start-Sleep 10
  Stage 'deploy-restart-audit' (Tester "node deploy/audit-cli.js --url https://coordinator:8443 --trust /pd/shared/trust.json --insecure") | Out-Null
}
DC 'down'
$fails = (Get-Content $Sum | Select-String "`tFAIL`t").Count
Set-Content (Join-Path $Out 'DONE.txt') ("finished {0}; failures: {1}" -f (Get-Date -Format s), $fails) -Encoding Ascii
Note "ALL DONE. failures: $fails. Summary: $Sum"
Get-Content $Sum | Write-Host
