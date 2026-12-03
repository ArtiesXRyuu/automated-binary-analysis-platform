# Run in an x64 Visual Studio Developer PowerShell or Command Prompt.
$ErrorActionPreference = 'Stop'
if ($env:VSCMD_ARG_TGT_ARCH -ne 'x64') {
    [Console]::Error.WriteLine('Start an x64 Visual Studio Developer environment before building.')
    exit 2
}
$driver = Join-Path $PSScriptRoot 'fixture.py'
& python $driver build-pe
exit $LASTEXITCODE
