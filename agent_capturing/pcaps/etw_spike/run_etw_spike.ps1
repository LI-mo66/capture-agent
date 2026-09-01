$ErrorActionPreference = 'Stop'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$etl = Join-Path $dir 'm0.etl'
Remove-Item (Join-Path $dir 'done.txt') -ErrorAction SilentlyContinue
Remove-Item $etl -ErrorAction SilentlyContinue
netsh trace start capture=no provider=Microsoft-Windows-Kernel-Network tracefile="$etl" maxSize=64 filemode=circular > (Join-Path $dir 'ps_start.txt')
Start-Sleep -Seconds 30
netsh trace stop > (Join-Path $dir 'ps_stop.txt')
Set-Content -Path (Join-Path $dir 'done.txt') -Value 'ok'
