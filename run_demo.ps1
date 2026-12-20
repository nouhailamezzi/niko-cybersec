$ErrorActionPreference = "Stop"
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

& $python -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

& $python -m pip install -r dashboard/requirements.txt
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

& $python -m pytest -v
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

& $python -m niko.cli run --scenario default --out reports/latest.json --slow
exit $LASTEXITCODE
