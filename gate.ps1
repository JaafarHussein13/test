# gate.ps1 - Secure Code Gate: one-command local runner for Windows
# (the local twin of .github/workflows/gate.yml). Windows PowerShell 5.1+.
#
# Put this file in the repo root (next to README.md), then:
#   Set-ExecutionPolicy -Scope CurrentUser RemoteSigned   # one-time, to run .ps1 files
#   .\gate.ps1            # full run: prereq check -> rule tests -> 4 scans -> gate
#                         #           -> autofix -> metrics -> tests (all outputs land
#                         #           in their directories automatically)
#   .\gate.ps1 check      # verify the toolchain is installed (prints install hints)
#   .\gate.ps1 scan       # scanners only (writes gate-reports\*.json)
#   .\gate.ps1 gate       # decision only (needs gate-reports\*.json to exist;
#                         #             also copies the report to docs\evidence\ dated)
#   .\gate.ps1 tests      # gauntlet + engine unit tests + semgrep rule tests
#                         #             (outputs captured to docs\evidence\, dated)
#   .\gate.ps1 fix        # autofix suggestions only (docs\autofix\)
#   .\gate.ps1 metrics    # append this run to docs\metrics\history.csv
#   .\gate.ps1 app        # run the (vulnerable!) demo app on localhost:5000
#   .\gate.ps1 clean      # delete the transient gate-reports\ outputs
#
# Where every output goes (created automatically, never by hand - the
# committed counterpart of src/gate/paths.py):
#   gate-reports\      raw scanner JSONs + gate-report.* + metrics.json (transient)
#   docs\evidence\     date-stamped evidence pack: YYYY-MM-DD-gate-report.md,
#                      YYYY-MM-DD-gauntlet.txt, YYYY-MM-DD-engine-tests.txt,
#                      YYYY-MM-DD-semgrep-test.txt (same-day reruns overwrite)
#   docs\metrics\      history.csv, one appended row per recorded run
#   docs\autofix\      requirements-suggested.txt
#
# Exit codes:
#   .\gate.ps1 gate  -> the ENGINE's own contract: 0 = PASS/WARN, 1 = BLOCK
#                       (EXPECTED on the fixture state - seeded flaws are
#                       intentional; CI shows red on purpose), 2 = config error
#   .\gate.ps1 all   -> 0 = the whole flow ran and all tests passed (a BLOCK
#                       verdict is reported but is the expected fixture outcome),
#                       2 = prerequisite/scan/test/config failure
#
# Tool lookup: gitleaks.exe / trivy.exe must be on PATH, OR sitting in a
# "tools" folder next to this script (auto-detected, no PATH editing needed).

param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Task)

$SemgrepPin  = '1.189.0'
$GitleaksPin = '8.28.0'
$TrivyPin    = '0.77.0'

# Output destinations - keep in sync with src/gate/paths.py.
$ReportsDir  = 'gate-reports'
$EvidenceDir = 'docs\evidence'
$MetricsDir  = 'docs\metrics'
$AutofixDir  = 'docs\autofix'
$EvidenceDate = [DateTime]::UtcNow.ToString('yyyy-MM-dd')

$script:LastRc = 0
$script:GateRc = 0

Set-Location -LiteralPath $PSScriptRoot

# Create every destination up front: nothing downstream ever needs a manual
# mkdir, and a fresh clone runs without touching Explorer.
function Ensure-OutputDirs {
  foreach ($d in @($ReportsDir, $EvidenceDir, $MetricsDir, $AutofixDir)) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
  }
}

# Resolve tools once and use these exact executables for checks and execution.
# Prefer the repository venv; otherwise use the active PATH (including an activated
# external venv such as %LOCALAPPDATA%\CodeGate\venv).
function Resolve-Executable([string]$Name) {
  $command = Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue |
    Select-Object -First 1
  if ($null -eq $command) { return $null }
  return $command.Definition
}

$toolsDir = Join-Path $PSScriptRoot 'tools'
if (Test-Path -LiteralPath $toolsDir -PathType Container) {
  $env:PATH = "$toolsDir;$env:PATH"
}

$VenvPy = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (Test-Path -LiteralPath $VenvPy -PathType Leaf) {
  $script:PythonExe = $VenvPy
} else {
  $script:PythonExe = Resolve-Executable 'python'
}
$script:SemgrepExe = Resolve-Executable 'semgrep'
$script:GitleaksExe = Resolve-Executable 'gitleaks'
$script:TrivyExe = Resolve-Executable 'trivy'

# Run a version command without a Select-Object pipeline. Capture the native
# exit code immediately, before any other PowerShell command can affect it.
function Test-NativeTool([string]$Label, [string]$Executable, [string[]]$Arguments) {
  if ([string]::IsNullOrWhiteSpace($Executable)) {
    return [pscustomobject]@{ Found = $false; ExitCode = 127; Version = '' }
  }

  $output = & $Executable @Arguments 2>&1
  $exitCode = $LASTEXITCODE
  $versionLine = @($output | ForEach-Object { "$_".Trim() } |
    Where-Object { $_ -ne '' } | Select-Object -First 1)
  $version = if ($versionLine.Count -gt 0) { $versionLine[0] } else { '(no version output)' }

  return [pscustomobject]@{
    Found = ($exitCode -eq 0)
    ExitCode = $exitCode
    Version = $version
  }
}

function Step([string]$m)    { Write-Host "`n== $m ==" -ForegroundColor Cyan }
function Ok([string]$m)      { Write-Host "[OK] $m" -ForegroundColor Green }
function Bad([string]$m)     { Write-Host "[X ] $m" -ForegroundColor Red }
function Note([string]$m)    { Write-Host $m -ForegroundColor Yellow }

function Invoke-Check {
  Step "Toolchain check (expected versions: semgrep $SemgrepPin / gitleaks $GitleaksPin / trivy $TrivyPin)"
  $script:Missing = @()

  $pythonResult = Test-NativeTool 'python' $script:PythonExe @('--version')
  if ($pythonResult.Found) { Ok "python $($pythonResult.Version) [$($script:PythonExe)]" } else {
    Bad "python missing or failed - install Python 3.10+ or activate the intended virtual environment"
    $script:Missing += 'python'
  }

  $semgrepResult = Test-NativeTool 'semgrep' $script:SemgrepExe @('--version')
  if ($semgrepResult.Found) { Ok "semgrep $($semgrepResult.Version) [$($script:SemgrepExe)]" } else {
    Bad "semgrep missing or failed - install with: & `"$($script:PythonExe)`" -m pip install 'semgrep==$SemgrepPin'"
    $script:Missing += 'semgrep'
  }

  $gitleaksResult = Test-NativeTool 'gitleaks' $script:GitleaksExe @('version')
  if ($gitleaksResult.Found) { Ok "gitleaks $($gitleaksResult.Version) [$($script:GitleaksExe)]" } else {
    Bad "gitleaks missing or failed - put gitleaks.exe in tools\ or on PATH"
    $script:Missing += 'gitleaks'
  }

  $trivyResult = Test-NativeTool 'trivy' $script:TrivyExe @('--version')
  if ($trivyResult.Found) { Ok "trivy $($trivyResult.Version) [$($script:TrivyExe)]" } else {
    Bad "trivy missing or failed - put trivy.exe in tools\ or on PATH"
    $script:Missing += 'trivy'
  }

  if ($pythonResult.Found) {
    & $script:PythonExe -c "import yaml, requests" 2>$null
    $dependencyRc = $LASTEXITCODE
    if ($dependencyRc -eq 0) { Ok "Python engine dependencies (PyYAML, requests)" } else {
      Bad "Python dependencies missing - run: `"$($script:PythonExe)`" -m pip install -r src\gate\requirements.txt"
      $script:Missing += 'python-dependencies'
    }
  } else {
    Bad 'Cannot verify Python dependencies because Python is unavailable.'
    $script:Missing += 'python-dependencies'
  }

  if ($script:Missing.Count -gt 0) {
    Note "Missing or failed: $($script:Missing -join ', ')"
    $script:LastRc = 2
  } else {
    Ok "All prerequisites present."
    $script:LastRc = 0
  }
}

function Invoke-Scan {
  Ensure-OutputDirs

  Step "Layer 0: rule regression tests"
  Copy-Item 'src\rules\semgrep\vulnerablebank-rules.yaml' 'src\rules\semgrep\tests\' -Force
  & $script:SemgrepExe --test src\rules\semgrep\tests
  if ($LASTEXITCODE -ne 0) { Bad 'Rule tests FAILED'; $script:LastRc = 2; return }

  Step "Layer 1/4: secrets (gitleaks)"
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  & $script:GitleaksExe dir . --config .gitleaks.toml --report-format json `
    --report-path (Join-Path $ReportsDir 'gitleaks.json') --exit-code 0 --redact --no-banner
  $sw.Stop()
  if ($LASTEXITCODE -ne 0) { Bad 'gitleaks FAILED'; $script:LastRc = 2; return }
  Add-Content (Join-Path $ReportsDir 'scan-times.tsv') "secrets`t$($sw.ElapsedMilliseconds)"

  Step "Layer 2/4: SAST (semgrep, 9 custom rules)"
  $sw.Restart()
  & $script:SemgrepExe scan --config src\rules\semgrep\vulnerablebank-rules.yaml `
    --json --output (Join-Path $ReportsDir 'semgrep.json') target-app
  $sw.Stop()
  if ($LASTEXITCODE -ne 0) { Bad 'semgrep FAILED'; $script:LastRc = 2; return }
  Add-Content (Join-Path $ReportsDir 'scan-times.tsv') "sast`t$($sw.ElapsedMilliseconds)"

  Step "Layer 3/4: SCA (trivy vuln)"
  $sw.Restart()
  & $script:TrivyExe fs --scanners vuln --format json `
    --timeout 60m --output (Join-Path $ReportsDir 'trivy-vuln.json') --exit-code 0 target-app
  $sw.Stop()
  if ($LASTEXITCODE -ne 0) { Bad 'trivy vuln FAILED'; $script:LastRc = 2; return }
  Add-Content (Join-Path $ReportsDir 'scan-times.tsv') "sca`t$($sw.ElapsedMilliseconds)"

  Step "Layer 4/4: misconfig (trivy)"
  $sw.Restart()
  & $script:TrivyExe fs --scanners misconfig --format json `
    --output (Join-Path $ReportsDir 'trivy-misconfig.json') --exit-code 0 target-app
  $sw.Stop()
  if ($LASTEXITCODE -ne 0) { Bad 'trivy misconfig FAILED'; $script:LastRc = 2; return }
  Add-Content (Join-Path $ReportsDir 'scan-times.tsv') "misconfig`t$($sw.ElapsedMilliseconds)"

  Ok "All scanner reports written to $ReportsDir\"
  $script:LastRc = 0
}

function Invoke-Gate {
  Ensure-OutputDirs
  if (-not (Test-Path (Join-Path $ReportsDir 'gitleaks.json'))) {
    Note "No scanner reports - run '.\gate.ps1 scan' first."
    $script:LastRc = 2; return }
  # run_gate.py writes gate-reports\gate-report.* AND the date-stamped
  # docs\evidence\YYYY-MM-DD-gate-report.md copy itself (see paths.py).
  & $script:PythonExe src\gate\run_gate.py
  $script:GateRc  = $LASTEXITCODE
  $script:LastRc  = $LASTEXITCODE
}

function Invoke-Tests {
  Ensure-OutputDirs
  Step "Gauntlet acceptance test"
  $out = & $script:PythonExe tests\test_gauntlet.py 2>&1
  $gauntletLog = Join-Path $EvidenceDir "$EvidenceDate-gauntlet.txt"
  $out | ForEach-Object { "$_" } | Out-File $gauntletLog -Encoding utf8
  $out | Select-Object -Last 2 | ForEach-Object { Write-Host "$_" }
  Ok "evidence saved: $gauntletLog"
  if ($LASTEXITCODE -ne 0) { Bad "Gauntlet FAILED - full output: $gauntletLog"; $script:LastRc = 2; return }

  Step "Engine unit tests"
  $out = & $script:PythonExe tests\test_engine.py 2>&1
  $engineLog = Join-Path $EvidenceDir "$EvidenceDate-engine-tests.txt"
  $out | ForEach-Object { "$_" } | Out-File $engineLog -Encoding utf8
  $out | Select-Object -Last 1 | ForEach-Object { Write-Host "$_" }
  Ok "evidence saved: $engineLog"
  if ($LASTEXITCODE -ne 0) { Bad "Engine tests FAILED - full output: $engineLog"; $script:LastRc = 2; return }

  Step "Semgrep rule regression tests"
  Copy-Item 'src\rules\semgrep\vulnerablebank-rules.yaml' 'src\rules\semgrep\tests\' -Force
  $out = & $script:SemgrepExe --test src\rules\semgrep\tests 2>&1
  $rulesLog = Join-Path $EvidenceDir "$EvidenceDate-semgrep-test.txt"
  $out | ForEach-Object { "$_" } | Out-File $rulesLog -Encoding utf8
  $out | Select-Object -Last 2 | ForEach-Object { Write-Host "$_" }
  Ok "evidence saved: $rulesLog"
  if ($LASTEXITCODE -ne 0) { Bad "Rule tests FAILED - full output: $rulesLog"; $script:LastRc = 2; return }
  $script:LastRc = 0
}

function Invoke-Fix {
  Ensure-OutputDirs
  & $script:PythonExe src\gate\autofix.py
  $script:LastRc = $LASTEXITCODE
}

function Invoke-Metrics {
  Ensure-OutputDirs
  & $script:PythonExe src\gate\record_metrics.py
  if ($LASTEXITCODE -ne 0) {
    Note 'metrics recording failed (non-fatal: the run verdict stands)'
  } else {
    Ok "metrics row appended to $(Join-Path $MetricsDir 'history.csv')"
  }
}

function Invoke-App {
  Note 'WARNING: VulnerableBank is deliberately insecure. localhost demo only - never expose it.'
  # Run the demo in its own venv (.venv-demo). The fixture pins requests==2.25.0
  # (seeded SCA finding D2 - do not change that pin), which requires urllib3<1.27,
  # while the gate toolchain needs semgrep==1.189.0 (urllib3~=2.0) and
  # requests>=2.31.0. Installing the demo into the gate venv downgrades urllib3
  # and breaks the pinned toolchain. pyyaml is added because app.py imports yaml.
  $DemoPy = Join-Path $PSScriptRoot '.venv-demo\Scripts\python.exe'
  if (-not (Test-Path -LiteralPath $DemoPy -PathType Leaf)) {
    Step 'Creating .venv-demo (isolated venv for the demo app)'
    & $script:PythonExe -m venv (Join-Path $PSScriptRoot '.venv-demo')
    if ($LASTEXITCODE -ne 0) { Bad 'Could not create .venv-demo'; $script:LastRc = 2; return }
  }
  & $DemoPy -m pip install -q -r target-app\requirements.txt 'werkzeug==2.2.3' 'pyyaml>=6.0'
  if ($LASTEXITCODE -ne 0) { Bad 'Demo dependencies failed to install into .venv-demo'; $script:LastRc = 2; return }
  $env:FLASK_APP = 'app'
  Push-Location target-app
  & $DemoPy -m flask run --port 5000
  $script:LastRc = $LASTEXITCODE
  Pop-Location
}

function Invoke-Clean {
  if (Test-Path $ReportsDir) { Remove-Item $ReportsDir -Recurse -Force }
  Ok "Removed $ReportsDir\ (docs\evidence, docs\metrics, docs\autofix are kept - they are the committed record)"
  $script:LastRc = 0
}

function Invoke-All {
  Invoke-Check
  if ($script:LastRc -ne 0) { $script:LastRc = 2; return }
  Invoke-Scan
  if ($script:LastRc -ne 0) { $script:LastRc = 2; return }

  Write-Host ''
  Write-Host '================ THE GATE ================' -ForegroundColor Cyan
  Invoke-Gate
  Write-Host '==========================================' -ForegroundColor Cyan
  Write-Host ''

  Invoke-Fix          # autofix is informational; never fails the run
  Invoke-Metrics      # one history row per run; never fails the run
  Invoke-Tests
  if ($script:LastRc -ne 0) { $script:LastRc = 2; return }

  Write-Host ''
  if ($script:GateRc -eq 1) {
    Note 'Verdict: BLOCK (exit 1) - EXPECTED on the fixture state: the seeded flaws are intentional.'
    Note "Report: $(Join-Path $ReportsDir 'gate-report.md') (evidence copy: $(Join-Path $EvidenceDir "$EvidenceDate-gate-report.md"))"
  } elseif ($script:GateRc -eq 0) {
    Ok 'Verdict: PASS/WARN (exit 0).'
    Ok "Report: $(Join-Path $ReportsDir 'gate-report.md') (evidence copy: $(Join-Path $EvidenceDir "$EvidenceDate-gate-report.md"))"
  } else {
    Bad 'Configuration error (exit 2) - check scanner reports and policy.yaml.'
    $script:LastRc = 2
  }
}

function Show-Usage {
  Get-Content -LiteralPath $PSCommandPath -TotalCount 35
}

$t = 'all'
if ($Task -and $Task.Count -gt 0) { $t = $Task[0] }

switch ($t) {
  'all'     { Invoke-All }
  'check'   { Invoke-Check }
  'scan'    { Invoke-Scan }
  'gate'    { Invoke-Gate }
  'tests'   { Invoke-Tests }
  'fix'     { Invoke-Fix }
  'metrics' { Invoke-Metrics }
  'app'     { Invoke-App }
  'clean'   { Invoke-Clean }
  default   { Show-Usage; $script:LastRc = 0 }
}

exit $script:LastRc
