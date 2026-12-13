# Launch a full scan-worker fleet against the kpool scan server.
# Starts 1 GPU worker + $CpuWorkers CPU workers, each in its own
# console window. The server hands out disjoint ranges via
# scanned_ranges memory, so workers never overlap.
#
# Usage:
#   .\tools\run_scan_workers.ps1 -Pool 127.0.0.1:17410 -Worker 1YourBtcAddr
#   .\tools\run_scan_workers.ps1 -Pool host:17410 -Worker bc1q... -CpuWorkers 5
param(
    [Parameter(Mandatory=$true)][string]$Pool,
    [Parameter(Mandatory=$true)][string]$Worker,
    [string]$Watchlist = "watchlist.txt",
    [string]$Source = "",
    [int]$CpuWorkers = 5,
    [switch]$NoGpu
)

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$py = "python"
$common = @("-m", "kpool.scanworker", "--pool", $Pool,
            "--worker", $Worker, "--watchlist", $Watchlist)
if ($Source) { $common += @("--source", $Source) }

if (-not $NoGpu) {
    $gpuArgs = $common + @("--gpu")
    Start-Process $py -ArgumentList $gpuArgs -WorkingDirectory $root `
        -WindowStyle Normal
    Write-Host "[fleet] GPU worker started"
}

for ($i = 1; $i -le $CpuWorkers; $i++) {
    $cpuArgs = $common + @("--workers", "1")
    Start-Process $py -ArgumentList $cpuArgs -WorkingDirectory $root `
        -WindowStyle Minimized
}
Write-Host "[fleet] $CpuWorkers CPU workers started"
Write-Host "[fleet] total windows: $(if ($NoGpu) {0} else {1}) GPU + $CpuWorkers CPU"
