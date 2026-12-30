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
$f = @(Find-Collected '\$Boot')[0]
Assert-That ($f -and [Text.Encoding]::ASCII.GetString((Get-Head $f.FullName 7), 3, 4) -eq 'NTFS') '$Boot is a boot sector'
$f = @(Find-Collected '\$Secure_$SDS')[0]
Assert-That ($f -and [BitConverter]::ToUInt32((Get-Head $f.FullName 8), 4) -eq 0x100) '$SDS starts with the first descriptor'
# The journal is optional; when it is there, its first record must make sense.
$f = @(Find-Collected '\$Extend\$J')[0]
if ($f) {
    $b = Get-Head $f.FullName 1048576; $at = 0
    while ($at + 64 -lt $b.Length -and [BitConverter]::ToUInt32($b, $at) -eq 0) { $at += 8 }
    $len = [BitConverter]::ToUInt32($b, $at)
    Assert-That ([BitConverter]::ToUInt16($b, $at + 4) -in 2, 3 -and $len -ge 64 -and $len -lt 1024) '$J holds change records' "(at $at, length $len)"
    Write-Host "        $($f.Length) bytes"
}
else { Assert-That (@($entries | Where-Object { $_.command -like '*$UsnJrnl*' -and $_.message -like '*no change journal*' }).Count -gt 0) 'no $J, and the manifest says why' }
$f = @(Find-Collected '\ServiceProfiles\NetworkService\NTUSER.DAT' | Where-Object { $_.FullName.StartsWith((Join-Path $root 'C\'), [StringComparison]::OrdinalIgnoreCase) })
Assert-That ($f.Count -eq 1) 'the registry of the accounts of services' "($($f.Count))"
if (Test-Path -LiteralPath (Join-Path $root 'volatile')) {
    $v = Join-Path $root 'volatile'
    $p = @(Import-Csv (Join-Path $v 'process_details.csv'))
    Assert-That (@($p | Where-Object { $_.Sha256.Length -eq 64 }).Count -gt 20 -and @($p | Where-Object { $_.SignatureStatus -eq 'Valid' }).Count -gt 20 -and @($p | Where-Object { $_.User -like '*\SYSTEM' }).Count -gt 5) `
        'running programs have owner, hash and signature' "($($p.Count))"
    Assert-That (@([System.IO.File]::ReadAllLines((Join-Path $v 'named_pipes.txt')) -like '*\lsass').Count -eq 1) 'named pipes are listed'
    $w = @([System.IO.File]::ReadAllLines((Join-Path $v 'wmi_subscriptions.ndjson')) | ForEach-Object { $_ | ConvertFrom-Json })
    Assert-That ($w.Count -ge 6 -and @($w | Where-Object { $_.PSObject.Properties['Error'] }).Count -eq 0) 'WMI subscriptions could be read' "($($w.Count))"
    Assert-That (@(Import-Csv (Join-Path $v 'net_udp.csv')).Count -gt 0) 'UDP endpoints are listed'
    if ($meta.profile -eq 'full') { Assert-That (@(Import-Csv (Join-Path $v 'process_modules.csv')).Count -gt 500) 'and the libraries of each process' }
}
Assert-That (@($entries | Where-Object { $_.action -eq 'vss_snapshot' -and $_.status -ne 'ok' }).Count -eq 0) 'shadow copy available' `
    (($entries | Where-Object { $_.action -eq 'vss_snapshot' } | ForEach-Object { $_.message }) -join ' | ')

# Order and origin.
function Get-Position([string]$Action) { for ($i = 0; $i -lt $entries.Count; $i++) { if ($entries[$i].action -eq $Action) { return $i } }; return -1 }
$live = Get-Position 'processes'; $snapshot = Get-Position 'vss_snapshot'; $history = Get-Position 'vss_history'
if ($live -ge 0) { Assert-That ($live -lt $snapshot) 'live captures before the disk' "($live, $snapshot)" }
if ($ShadowsBefore -gt 0 -and $history -ge 0) {
    Assert-That ($history -lt $snapshot) 'existing shadow copies before making our own' "($history, $snapshot)"
    Assert-That (@($entries | Where-Object { $_.action -eq 'vss_historical' -and $_.target -like 'VSS1/*config/SYSTEM' }).Count -eq 1) 'and their hives collected'
}
foreach ($hive in 'SYSTEM', 'SOFTWARE', 'SAM', 'SECURITY', 'DEFAULT') {
    $e = @($entries | Where-Object { $_.target -match "^[A-Z]/.*/config/$hive(\.LOG[12])?$" -and $_.status -eq 'ok' })
    Assert-That ($e.Count -ge 2 -and @($e | Where-Object { $_.action -ne 'vss_copy' }).Count -eq 0) "$hive and its logs are from the same snapshot" `
        (($e | ForEach-Object { "$($_.action) $($_.target)" }) -join ' | ')
}
Assert-That (@($entries | Where-Object { $_.action -in 'registry_save', 'eventlog_export', 'esentutl_copy' }).Count -eq 0) 'no fallback was needed'

if ($ShadowsBefore -ge 0) {
    $after = @(Get-CimInstance Win32_ShadowCopy).Count
    Assert-That ($after -eq $ShadowsBefore) 'no shadow copy left behind' "(before $ShadowsBefore, after $after)"
}
Write-Host ''
if ($script:Failures) { Write-Host "$script:Failures check(s) failed"; exit 1 }
Write-Host 'All tests passed'
