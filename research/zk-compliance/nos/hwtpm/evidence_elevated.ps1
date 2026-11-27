# Run tbs_tpm.py evidence with administrator rights: Windows TBS blocks
# TPM2_PCR_Extend for non-elevated callers. Output goes to results/hwtpm/.
$R = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$py = 'D:\sih\.venv\Scripts\python.exe'
$out = "$R\results\hwtpm"
& $py -I "$R\nos\hwtpm\tbs_tpm.py" evidence "$R\zk\core\tests\fixtures\attest\running.conf" "$out\ev" `
    "$out\ref\ima.bin" "$out\ref\golden.bin" --quotes 10 > "$out\evidence_run.json" 2> "$out\evidence_run.err"
"exit $LASTEXITCODE" | Out-File -Encoding ascii "$out\evidence_run.done"
