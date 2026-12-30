<#
Checks the output of a REAL, elevated collection: seals, contents and what was left on the
host. It does not collect anything itself, so run artifact-extract.ps1 first, on a machine
you can afford to (CI does it on a throwaway runner, before and after counting shadow copies).

    .\Test-RealRun.ps1 -Output <folder> -ExitCode <n> -ShadowsBefore <n>
#>
param(
    [Parameter(Mandatory = $true)][string]$Output,
    [int]$ExitCode = 0,
    [int]$ShadowsBefore = -1
)
$ErrorActionPreference = 'Stop'
$script:Failures = 0
function Assert-That([bool]$Condition, [string]$Name, [string]$Detail = '') {
    if ($Condition) { Write-Host "  PASS  $Name"; return }
    $script:Failures++
    Write-Host "  FAIL  $Name $Detail"
    if ($env:GITHUB_ACTIONS) { Write-Host "::error::$Name $Detail" }
}
function Get-Head([string]$Path, [int]$Count) {
    $s = [System.IO.File]::OpenRead($Path)
    try { $b = New-Object byte[] $Count; $n = $s.Read($b, 0, $Count); return , $b[0..([math]::Max($n, 1) - 1)] } finally { $s.Dispose() }
}

Assert-That ($ExitCode -in 0, 2) 'exit code is 0 or 2' "($ExitCode)"
$zips = @(Get-ChildItem -LiteralPath $Output -Filter *.zip)
Assert-That ($zips.Count -eq 1) 'one archive' "($($zips.Count))"
if ($zips.Count -ne 1) { exit 1 }
Assert-That (@(Get-ChildItem -LiteralPath $Output -Directory).Count -eq 0) 'working folder removed after verification'
$seal = ([System.IO.File]::ReadAllText("$($zips[0].FullName).sha256") -split '\s+')[0]
Assert-That ((Get-FileHash -LiteralPath $zips[0].FullName).Hash -eq $seal) 'archive seal'

$x = Join-Path $Output 'extracted'
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::ExtractToDirectory($zips[0].FullName, $x)
$root = (Get-ChildItem -LiteralPath $x -Directory)[0].FullName
$manifest = Join-Path $root 'collection_manifest.ndjson'
$seal = ([System.IO.File]::ReadAllText((Join-Path $root 'manifest.sha256')) -split '\s+')[0]
Assert-That ((Get-FileHash -LiteralPath $manifest).Hash -eq $seal) 'manifest seal'
$entries = @([System.IO.File]::ReadAllLines($manifest) | ForEach-Object { $_ | ConvertFrom-Json })
$errors = @($entries | Where-Object { $_.status -eq 'error' })
Assert-That ($errors.Count -eq 0) 'no step failed' (($errors | Select-Object -First 5 | ForEach-Object { "$($_.action): $($_.command): $($_.message)" }) -join ' | ')
$entries | Where-Object { $_.status -notin 'ok', 'error' } | Group-Object action, status | ForEach-Object { Write-Host "        $($_.Count) x $($_.Name)" }

$meta = [System.IO.File]::ReadAllText((Join-Path $root 'metadata.json')) | ConvertFrom-Json
Assert-That ($meta.outcome -eq 'complete') 'metadata says the run completed' "($($meta.outcome))"

$files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force)
function Find-Collected([string]$Suffix) {
    $files | Where-Object { $_.FullName.EndsWith($Suffix, [StringComparison]::OrdinalIgnoreCase) -and $_.Length -gt 0 }
}
foreach ($hive in 'SYSTEM', 'SOFTWARE', 'SAM', 'SECURITY') {
    $f = @(Find-Collected "\config\$hive")[0]
    Assert-That ($f -and [Text.Encoding]::ASCII.GetString((Get-Head $f.FullName 4)) -eq 'regf') "$hive is a registry hive"
}
$f = @(Find-Collected '\NTUSER.DAT')[0]
Assert-That ($f -and [Text.Encoding]::ASCII.GetString((Get-Head $f.FullName 4)) -eq 'regf') 'NTUSER.DAT is a registry hive'
$f = @(Find-Collected '\$MFT')[0]
Assert-That ($f -and [Text.Encoding]::ASCII.GetString((Get-Head $f.FullName 4)) -eq 'FILE') '$MFT starts with a FILE record'
$f = @(Find-Collected '\$LogFile')[0]
Assert-That ($f -and [Text.Encoding]::ASCII.GetString((Get-Head $f.FullName 4)) -eq 'RSTR') '$LogFile starts with a restart page'
$f = @(Find-Collected '\Security.evtx')[0]
Assert-That ($f -and [Text.Encoding]::ASCII.GetString((Get-Head $f.FullName 7)) -eq 'ElfFile') 'Security.evtx is an event log'
Assert-That (@($entries | Where-Object { $_.action -eq 'vss_snapshot' -and $_.status -ne 'ok' }).Count -eq 0) 'shadow copy available' `
    (($entries | Where-Object { $_.action -eq 'vss_snapshot' } | ForEach-Object { $_.message }) -join ' | ')

if ($ShadowsBefore -ge 0) {
    $after = @(Get-CimInstance Win32_ShadowCopy).Count
    Assert-That ($after -eq $ShadowsBefore) 'no shadow copy left behind' "(before $ShadowsBefore, after $after)"
}
Write-Host ''
if ($script:Failures) { Write-Host "$script:Failures check(s) failed"; exit 1 }
Write-Host 'All tests passed'
