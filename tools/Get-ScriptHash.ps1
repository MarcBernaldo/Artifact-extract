<#
.SYNOPSIS
    Hashes the collectors, for an endpoint allowlist or before a release.
.DESCRIPTION
    Prints version, size and hashes of both collectors and says whether each one matches the
    published SHA256SUMS. Exits 1 if any does not. It only reads files: nothing is collected.

        .\tools\Get-ScriptHash.ps1                    # check, and show the hashes
        .\tools\Get-ScriptHash.ps1 -Csv hashes.csv    # the same, to attach to a request
        .\tools\Get-ScriptHash.ps1 -Update            # rewrite SHA256SUMS after a change
#>
param([switch]$Update, [string]$Csv = '')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$sums = Join-Path $root 'SHA256SUMS'
$names = 'artifact-extract.ps1', 'artifact-extract.sh'

if ($Update) {
    $lines = foreach ($n in $names) { '{0} *{1}' -f (Get-FileHash -LiteralPath (Join-Path $root $n) -Algorithm SHA256).Hash.ToLower(), $n }
    [System.IO.File]::WriteAllText($sums, ($lines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))
}
$published = @{}
foreach ($l in [System.IO.File]::ReadAllLines($sums)) { if ($l -match '^([0-9a-fA-F]{64}) [ *](.+)$') { $published[$Matches[2]] = $Matches[1].ToLower() } }

$rows = foreach ($n in $names) {
    $path = Join-Path $root $n
    $text = [System.IO.File]::ReadAllText($path)
    $hash = @{}
    foreach ($a in 'SHA256', 'SHA1', 'MD5') { $hash[$a] = (Get-FileHash -LiteralPath $path -Algorithm $a).Hash.ToLower() }
    [pscustomobject]@{
        File      = $n
        Version   = if ($text -match "(?m)^\s*(?:\`$script:CollectorVersion = |COLLECTOR_VERSION=)'([^']+)'") { $Matches[1] } else { '?' }
        Bytes     = (Get-Item -LiteralPath $path).Length
        Published = if ($published[$n] -eq $hash.SHA256) { 'match' } else { 'MISMATCH' }
        SHA256    = $hash.SHA256; SHA1 = $hash.SHA1; MD5 = $hash.MD5
    }
}
$rows | Format-List
if ($Csv) { $rows | Export-Csv -LiteralPath $Csv -NoTypeInformation -Encoding UTF8; Write-Host "Written to $Csv" }
if (@($rows | Where-Object { $_.Published -ne 'match' }).Count) {
    Write-Host 'A script does not match SHA256SUMS: it was modified, or its line endings were converted. Do not allowlist it.'
    exit 1
}
exit 0
