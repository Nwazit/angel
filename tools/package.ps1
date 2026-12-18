# Builds the ANGEL release binaries and fills setup/payload/ with gzipped copies,
# which setup/src/main.rs embeds (include_bytes!) when building the installer.
# Run this before `cargo build --release -p angel-setup`.
param([string]$TargetDir)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
if (-not $TargetDir) { $TargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root "target" } }

Push-Location $root
try {
    cargo build --release -p angel-engine -p angel-ui
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
    $rel = Join-Path $TargetDir "release"
    $payload = Join-Path $root "setup\payload"
    New-Item -ItemType Directory -Force $payload | Out-Null
    foreach ($n in @("angel-engine.exe", "angel-ui.exe")) {
        $src = Join-Path $rel $n
        $dst = Join-Path $payload "$n.gz"
        $in = [IO.File]::OpenRead($src)
        $out = [IO.File]::Create($dst)
        $gz = New-Object IO.Compression.GzipStream($out, [IO.Compression.CompressionLevel]::Optimal)
        $in.CopyTo($gz); $gz.Dispose(); $out.Dispose(); $in.Dispose()
        "packed {0} -> {1} ({2:N0} KB)" -f $n, $dst, ((Get-Item $dst).Length / 1KB)
    }
}
finally { Pop-Location }
