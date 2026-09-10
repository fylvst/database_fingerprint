param(
    [string]$Dataset = "dataset/Video_Games_5.json/Video_Games_5.json",
    [string]$Output = "results/baseline_comparison",
    [int]$SampleSize = 96,
    [string]$BuildDir = "build/hidden-fp"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $Output | Out-Null

$targets = @("ndss_video_games_metrics", "orrc_video_games_metrics", "clf_video_games_e2e")
cmake -S . -B $BuildDir
if ($LASTEXITCODE -ne 0) { throw "CMake configure failed" }
cmake --build $BuildDir --target $targets --parallel 4
if ($LASTEXITCODE -ne 0) { throw "CMake build failed" }

$suffix = if ($IsWindows -or $env:OS -eq "Windows_NT") { ".exe" } else { "" }
foreach ($target in $targets) {
    $program = Join-Path $BuildDir ($target + $suffix)
    & $program $Dataset $Output $SampleSize
    if ($LASTEXITCODE -ne 0) { throw "$target failed with exit code $LASTEXITCODE" }
}

$environment = [ordered]@{
    generated_at = (Get-Date).ToUniversalTime().ToString("o")
    dataset = (Resolve-Path $Dataset).Path
    sample_size = $SampleSize
    os = [System.Environment]::OSVersion.VersionString
    processor_count = [System.Environment]::ProcessorCount
    git_commit = (git rev-parse HEAD 2>$null)
    result_files = @("ndss_results.csv", "orrc_results.csv", "clf_results.csv")
}
$environment | ConvertTo-Json -Depth 3 | Set-Content -Encoding utf8 (Join-Path $Output "environment.json")
Write-Host "All results written to $((Resolve-Path $Output).Path)"
