@echo off
REM MerkleVote-RF: double-click to run every automated test on this PC (needs Docker Desktop running).
REM Uses a separate test election (pilot-data-test, port 8543); a real election in pilot-data is not touched.
REM Takes about 2-3 hours the first time (image build + key generation + tests). Results: results\pc-run\
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\test_all_windows.ps1" %*
echo.
echo Finished. Results are in results\pc-run\SUMMARY.tsv
pause
