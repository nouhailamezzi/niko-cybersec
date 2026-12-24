$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    $bootstrap = Get-Command python -ErrorAction SilentlyContinue
    if (-not $bootstrap) {
        throw "Python is required to create .venv."
    }
    & $bootstrap.Source -m venv .venv
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

& $python -m pip install -r requirements.txt 2>&1
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

& $python -m pip install -r dashboard/requirements.txt 2>&1
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

& $python -m pytest -v 2>&1
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

$sandbox = Join-Path $root "sandbox\run-demo"
$report = Join-Path $root "reports\latest.json"
& $python -m niko.cli run --scenario default --out $report --sandbox-dir $sandbox --slow 2>&1
exit $LASTEXITCODE
