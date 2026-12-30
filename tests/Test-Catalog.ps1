<#
    Does the collector still ask for everything it used to? Runs the disk module with every
    function that touches a disk replaced by one that writes down what it was asked for, and
    compares that with tests\baseline\windows.txt, taken from version 0.4 before the list of
    artifacts became a catalog. More is fine; anything missing fails. No elevation needed.

        powershell -File tests\Test-Catalog.ps1
#>
param([switch]$Exact)       # also fail on anything new: for a change meant to change nothing
$ErrorActionPreference = 'Stop'
$script:Failures = 0
function Assert-True($Condition, [string]$What, $Detail = '') {
    if ($Condition) { Write-Host "  PASS  $What" -ForegroundColor Green }
    else { Write-Host "  FAIL  $What  $Detail" -ForegroundColor Red; $script:Failures++; if ($env:GITHUB_ACTIONS) { Write-Host "::error::$What $Detail" } }
}
$collector = Join-Path (Split-Path -Parent $PSScriptRoot) 'artifact-extract.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($collector, [ref]$null, [ref]$null)
$names = 'Collect-DiskFiles', 'Collect-ShadowHistory', 'Expand-CatalogPath', 'Test-InProfile'
$parts = @($ast.FindAll({ param($n)
            ($n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $names) -or
            ($n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:Catalog') }, $true))
if ($parts.Count -ne $names.Count + 1) { throw "found $($parts.Count) of the pieces this test runs" }
. ([scriptblock]::Create(($parts | ForEach-Object { $_.Extent.Text }) -join "`n"))

function Add-Request([string]$Line) { $script:Asked.Add($Line) }
function Add-DiskFile($Source) { Add-Request "file $Source" }
function Add-Hive($Path) { foreach ($x in '', '.LOG1', '.LOG2') { Add-Request "file $Path$x" } }
function Add-DiskTree($Root, $Filter = '*') { foreach ($x in $Filter) { Add-Request "tree $Root $x" } }
function Save-SystemHives { Add-Request 'save system hives' }
function Save-LoadedUserHives { Add-Request 'save user hives' }
function Export-EventLogs($LogDir) { Add-Request "export $LogDir" }
function Get-ExistingShadowCopies { , @(@{ ID = 'x'; DeviceObject = 'S:'; InstallDate = 'd' }) }
function Mount-ShadowDevice { 'S:' }
function Dismount-ShadowDevice { }
function Write-Log { }
function Resolve-Source([string]$Path) { $Path }
function Write-Manifest { }
function Get-ShadowDirs { 'S:\Users\ana', 'S:\Users\ben' }
function Add-VssFile($Root, $Prefix, $Rel) { Add-Request "file $Prefix $Rel" }
function Add-VssTree($Root, $Prefix, $RelRoot, $Pattern = '*') { foreach ($x in $Pattern) { Add-Request "tree $Prefix $RelRoot $x" } }

$saved = $env:SystemRoot, $env:SystemDrive, $env:ProgramData
$got = New-Object 'System.Collections.Generic.List[string]'
$perProfile = @{}
try {
    $env:SystemRoot = 'C:\Windows'; $env:SystemDrive = 'C:'; $env:ProgramData = 'C:\ProgramData'
    $script:SystemLetter = 'C'
    foreach ($case in @($true, $true), @($true, $false), @($false, $false)) {
        foreach ($Profile in 'quick', 'full', 'ransomware', 'web', 'dc') {
            $script:IsElevated = $case[0]; $script:Snapshots = @{}
            if ($case[1]) { $script:Snapshots['C'] = 1 }
            $script:Asked = New-Object 'System.Collections.Generic.List[string]'
            Collect-DiskFiles -Profiles 'C:\Users\ana', 'D:\ben' -Volumes 'C', 'D'
            if ($case[1]) { $perProfile[$Profile] = @($script:Asked) }
            if ($Profile -in 'quick', 'full') { foreach ($l in $script:Asked) { $got.Add("elevated=$($case[0]) snapshot=$($case[1]) $Profile | $l") } }
        }
    }
    $script:IsElevated = $true
    $script:Asked = New-Object 'System.Collections.Generic.List[string]'
    Collect-ShadowHistory
    foreach ($l in $script:Asked) { $got.Add("history | $l") }
}
finally { $env:SystemRoot, $env:SystemDrive, $env:ProgramData = $saved }

$want = [System.IO.File]::ReadAllLines((Join-Path $PSScriptRoot 'baseline\windows.txt'))
$diff = @(Compare-Object $want @($got))
$lost = @($diff | Where-Object { $_.SideIndicator -eq '<=' } | ForEach-Object { $_.InputObject })
$new = @($diff | Where-Object { $_.SideIndicator -eq '=>' } | ForEach-Object { $_.InputObject })
Assert-True ($want.Count -gt 400 -and $lost.Count -eq 0) "nothing that version 0.4 collected is missing ($($want.Count) requests)" (($lost | Select-Object -First 5) -join ' / ')
Write-Host "        $($new.Count) request(s) since then"
if ($Exact) { Assert-True ($new.Count -eq 0) 'and nothing is new' (($new | Select-Object -First 5) -join ' / ') }
foreach ($p in 'full', 'ransomware', 'web', 'dc') {
    $less = @($perProfile['quick'] | Where-Object { $_ -notin $perProfile[$p] }).Count
    $odd = @($perProfile[$p] | Where-Object { $_ -notin $perProfile['full'] }).Count
    Assert-True ($less -eq 0 -and $odd -eq 0 -and $perProfile[$p].Count -gt $perProfile['quick'].Count) "-Profile $p adds to quick, and full has it all" "$less, $odd"
}
# Folders whose name ends in something different on each host.
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid())
$saved = $env:SystemRoot, $env:SystemDrive, $env:ProgramData
try {
    foreach ($d in 'Tool Client (a1)', 'Tool Client (b2)', 'Tool', 'Other') { [void](New-Item -ItemType Directory "$tmp\$d") }
    $env:ProgramData = $tmp; $env:SystemDrive = 'C:'; $env:SystemRoot = 'C:\Windows'
    $f = @(Expand-CatalogPath '%programdata%\Tool Client*' | Sort-Object)
    Assert-True (($f -join '|') -eq "$tmp\Tool Client (a1)|$tmp\Tool Client (b2)") 'a folder with a wildcard gives every one that is there' ($f -join '|')
    Assert-True (@(Expand-CatalogPath '%programdata%\Nothing*').Count -eq 0) '... and nothing when there is none'
    Assert-True ((@(Expand-CatalogPath '%programfiles%\X') -join '|') -eq 'C:\Program Files\X|C:\Program Files (x86)\X') 'both folders of programs are looked at'
    Assert-True (@(Expand-CatalogPath '%services%\X' | Where-Object { $_ -like 'C:\Windows\*\X' }).Count -eq 4) 'and the profiles of the accounts of services'
}
finally { $env:SystemRoot, $env:SystemDrive, $env:ProgramData = $saved; Remove-Item -LiteralPath $tmp -Recurse -Force }
if ($script:Failures) { Write-Host "$script:Failures test(s) failed"; exit 1 }
Write-Host 'All tests passed'
