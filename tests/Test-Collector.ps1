<#
    Tests for the parts of artifact-extract.ps1 that decide whether evidence survives:
    running native tools, walking trees with unreadable folders, packing, verifying,
    sealing and being interrupted.

    Nothing is collected from this machine. The functions run against synthetic files,
    and the end-to-end cases run a copy of the collector whose collection modules are
    replaced by one that copies a synthetic folder. No elevation needed:

        powershell -File tests\Test-Collector.ps1
#>

$ErrorActionPreference = 'Stop'
$script:Failures = 0
function Assert-True {
    param($Condition, [string]$What, $Detail = '')
    if ($Condition) { Write-Host "  PASS  $What" -ForegroundColor Green }
    else { Write-Host "  FAIL  $What  $Detail" -ForegroundColor Red; $script:Failures++ }
}

$collector = Join-Path (Split-Path -Parent $PSScriptRoot) 'artifact-extract.ps1'
$engine = (Get-Process -Id $PID).Path
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('ae_test_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding($false)
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($collector, [ref]$null, [ref]$parseErrors)
Assert-True ($parseErrors.Count -eq 0) 'collector parses'
$functions = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)

# A folder whose contents cannot be listed, for whoever runs the test.
function Set-Denied {
    param([string]$Path, [bool]$Denied)
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'ListDirectory', 'Deny')
    $acl = Get-Acl -LiteralPath $Path
    if ($Denied) { $acl.AddAccessRule($rule) } else { [void]$acl.RemoveAccessRule($rule) }
    # Not Set-Acl: with a descriptor read back from disk it also tries to set the owner.
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSObject.Methods['SetAccessControl']) { $item.SetAccessControl($acl) }
    else { [System.IO.FileSystemAclExtensions]::SetAccessControl($item, $acl) }
}

# Synthetic source: hidden files, non-Latin names, an empty file, an unreadable folder.
$source = Join-Path $tmp 'source'
foreach ($d in 'user', 'denied', 'other\deep') { New-Item -ItemType Directory -Path (Join-Path $source $d) -Force | Out-Null }
$cyrillic = [string][char]0x041C + [char]0x0435 + [char]0x043D + [char]0x044E + '.txt'
$accented = 'Jos' + [char]0xE9 + ' ' + [char]0xF1 + '.txt'
[System.IO.File]::WriteAllText((Join-Path $source 'user\NTUSER.DAT'), 'hive', $utf8)
[System.IO.File]::SetAttributes((Join-Path $source 'user\NTUSER.DAT'), 'Hidden, System')
[System.IO.File]::WriteAllText((Join-Path $source "user\$cyrillic"), 'cyrillic', $utf8)
[System.IO.File]::WriteAllText((Join-Path $source "user\$accented"), 'accented', $utf8)
[System.IO.File]::WriteAllText((Join-Path $source 'other\deep\last.txt'), 'last', $utf8)
[System.IO.File]::WriteAllText((Join-Path $source 'other\empty.log'), '', $utf8)
[System.IO.File]::WriteAllText((Join-Path $source 'denied\unseen.txt'), 'x', $utf8)
Set-Denied (Join-Path $source 'denied') $true

# A runnable copy of the collector whose modules only touch the synthetic source.
$text = [System.IO.File]::ReadAllText($collector)
$stubs = @{
    'Collect-Disk'     = 'function Collect-Disk { Add-DiskTree -Root $env:AE_TEST_SOURCE; if ($env:AE_TEST_WAIT) { [System.IO.File]::WriteAllText($env:AE_TEST_WAIT, "ready"); Start-Sleep -Seconds 60 }; if ($env:AE_TEST_THROW) { throw "module failed" } }'
    'Collect-Volatile' = 'function Collect-Volatile { }'
}
foreach ($f in ($functions | Where-Object { $stubs.ContainsKey($_.Name) } | Sort-Object { - $_.Extent.StartOffset })) {
    $text = $text.Remove($f.Extent.StartOffset, $f.Extent.EndOffset - $f.Extent.StartOffset).Insert($f.Extent.StartOffset, $stubs[$f.Name])
}
$stubbed = Join-Path $tmp 'collector.ps1'
[System.IO.File]::WriteAllText($stubbed, $text, $utf8)
$env:AE_TEST_SOURCE = $source
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function Invoke-Collector {
    param([string]$Name, [string[]]$More = @())
    $out = Join-Path $tmp $Name
    $log = & $engine -NoProfile -ExecutionPolicy Bypass -File $stubbed -Output $out @More
    return @{ Exit = $LASTEXITCODE; Out = $out; Log = ($log -join "`n")
        Zip = @(Get-ChildItem $out -Filter '*.zip' -ErrorAction SilentlyContinue)
        Folder = @(Get-ChildItem $out -Directory -ErrorAction SilentlyContinue)
    }
}
function Read-Entry {
    param($Zip, [string]$Like)
    $e = @($Zip.Entries | Where-Object { $_.FullName -like $Like })[0]
    if (-not $e) { return $null }
    $r = New-Object System.IO.StreamReader($e.Open(), $utf8)
    try { return $r.ReadToEnd() } finally { $r.Dispose() }
}

try {
    Write-Host "`nNative tools" -ForegroundColor Cyan
    . ([scriptblock]::Create((($functions | Where-Object { $_.Name -in 'ConvertTo-NativeArgument', 'Resolve-NativeTool', 'Invoke-Native' } | ForEach-Object { $_.Extent.Text }) -join "`n")))
    $codes = @(1..20 | ForEach-Object { $null = Invoke-Native -Exe 'cmd.exe' -Arguments '/c', 'echo oops 1>&2 & exit 7'; $LASTEXITCODE } | Sort-Object -Unique)
    Assert-True ("$codes" -eq '7') 'a tool writing to stderr keeps its exit code, 20 times out of 20' "got $codes"
    Assert-True ($script:NativeError -like 'oops*') 'stderr is available for the manifest'
    $sw = [Diagnostics.Stopwatch]::StartNew(); $failure = ''
    try { $null = Invoke-Native -Exe 'ping.exe' -Arguments '-n', '30', '127.0.0.1' -TimeoutSec 1 } catch { $failure = $_.Exception.Message }
    Assert-True ($failure -like '*timed out*' -and $sw.Elapsed.TotalSeconds -lt 10) 'a hung tool is stopped' $failure
    $echo = Join-Path $tmp 'echo args.ps1'
    [System.IO.File]::WriteAllText($echo, 'foreach ($a in $args) { "<$a>" }', $utf8)
    $given = @('plain', 'with space', 'C:\trailing dir\', 'quo"te')
    $got = ((Invoke-Native -Exe $engine -Arguments (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $echo) + $given)).StdOut -split '\r?\n' | Where-Object { $_ }) -join '|'
    Assert-True ($got -eq (($given | ForEach-Object { "<$_>" }) -join '|')) 'arguments survive quoting' $got

    Write-Host "`nFull run" -ForegroundColor Cyan
    $run = Invoke-Collector 'full'
    Assert-True ($run.Zip.Count -eq 1 -and $run.Folder.Count -eq 0) 'one archive, working folder removed' $run.Log
    Assert-True ($run.Log -like '*archive verified*') 'archive verified before deleting'
    $z = [System.IO.Compression.ZipFile]::OpenRead($run.Zip[0].FullName)
    try {
        Assert-True ((Read-Entry $z '*/NTUSER.DAT') -eq 'hive') 'hidden files are in the archive'
        Assert-True ((Read-Entry $z "*/$cyrillic") -eq 'cyrillic') 'non-Latin file names survive'
        Assert-True ((Read-Entry $z "*/$accented") -eq 'accented') 'accented file names survive'
        Assert-True ((Read-Entry $z '*/deep/last.txt') -eq 'last') 'an unreadable folder does not cost its siblings'
        $manifest = Read-Entry $z '*/collection_manifest.ndjson'
        $lines = @($manifest -split "`n" | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
        $bad = @($lines | Where-Object { $_.action -eq 'source_unreadable' })
        Assert-True ($bad.Count -eq 1 -and $bad[0].command -like '*denied*') 'the unreadable folder is in the manifest'
        $empty = @($lines | Where-Object { $_.target -like '*empty.log' })
        Assert-True ($empty.Count -eq 1 -and $null -eq $empty[0].sha256 -and $empty[0].status -eq 'degraded') 'an empty file has a null hash and is not ok'
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $actual = [BitConverter]::ToString($sha.ComputeHash($utf8.GetBytes($manifest))).Replace('-', '').ToLower()
        Assert-True ((Read-Entry $z '*/manifest.sha256').StartsWith($actual)) 'manifest seal matches'
    }
    finally { $z.Dispose() }
    $seal = [System.IO.File]::ReadAllText("$($run.Zip[0].FullName).sha256")
    Assert-True ($seal.StartsWith((Get-FileHash $run.Zip[0].FullName -Algorithm SHA256).Hash.ToLower())) 'archive seal matches'
    $sids = @((Get-Acl $run.Zip[0].FullName).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value })
    $allowed = @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    Assert-True ($sids.Count -gt 0 -and @($sids | Where-Object { $_ -notin $allowed }).Count -eq 0) 'archive is private' "$sids"
    Assert-True ($run.Exit -eq 2) 'gaps give exit code 2' "got $($run.Exit)"

    Set-Denied (Join-Path $source 'denied') $false
    $run = Invoke-Collector 'clean' '-KeepFolder'
    $expected = if ($elevated) { 0 } else { 2 }
    Assert-True ($run.Exit -eq $expected) "nothing missing gives exit code $expected (elevated: $elevated)" "got $($run.Exit)"
    Assert-True ($run.Folder.Count -eq 1) '-KeepFolder keeps the folder'

    $env:AE_TEST_THROW = '1'
    $run = Invoke-Collector 'throws'
    $env:AE_TEST_THROW = $null
    Assert-True ($run.Exit -eq 2 -and $run.Zip.Count -eq 1) 'a failing module still yields a sealed archive' $run.Log

    Write-Host "`nArchive verification" -ForegroundColor Cyan
    . ([scriptblock]::Create((($functions | Where-Object { $_.Name -in 'New-CollectionArchive', 'Test-CollectionArchive' } | ForEach-Object { $_.Extent.Text }) -join "`n")))
    $outRoot = Join-Path $tmp 'case'
    New-Item -ItemType Directory -Path $outRoot | Out-Null
    $script:Hashes = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($n in 'a.bin', 'b.bin') {
        [System.IO.File]::WriteAllText("$outRoot\$n", $n, $utf8)
        $script:Hashes[$n] = (Get-FileHash "$outRoot\$n" -Algorithm SHA256).Hash.ToLower()
    }
    $files = [System.IO.Directory]::GetFiles($outRoot)
    New-CollectionArchive -Archive "$tmp\good.zip" -Files $files -Leaf 'case'
    Assert-True (@(Test-CollectionArchive -Archive "$tmp\good.zip" -Files $files -Leaf 'case').Count -eq 0) 'a faithful archive passes'
    New-CollectionArchive -Archive "$tmp\short.zip" -Files @($files[0]) -Leaf 'case'
    Assert-True ("$(Test-CollectionArchive -Archive "$tmp\short.zip" -Files $files -Leaf 'case')" -eq 'missing: b.bin') 'a missing file is reported'
    [System.IO.File]::WriteAllText("$outRoot\b.bin", 'B.bin', $utf8)
    New-CollectionArchive -Archive "$tmp\altered.zip" -Files $files -Leaf 'case'
    Assert-True ("$(Test-CollectionArchive -Archive "$tmp\altered.zip" -Files $files -Leaf 'case')" -eq 'content differs: b.bin') 'altered content of the same size is reported'

    . ([scriptblock]::Create((($functions | Where-Object { $_.Name -eq 'Compress-Collection' } | ForEach-Object { $_.Extent.Text }) -join "`n")))
    function Write-Log { param($Message, $Level) }
    function Assert-FreeSpace { param($Bytes) }
    $script:Counters = @{ bytes = 0 }
    [System.IO.File]::WriteAllText("$outRoot.zip", 'not ours', $utf8)
    Compress-Collection
    Assert-True (([System.IO.File]::ReadAllText("$outRoot.zip") -eq 'not ours') -and (Test-Path $outRoot)) 'an archive already there is left alone'

    Write-Host "`nClosing data" -ForegroundColor Cyan
    $run = Invoke-Collector 'closing' '-KeepFolder', '-Case', 'C-1', '-Operator', 'A "B"'
    $folder = $run.Folder[0].FullName
    $meta = [System.IO.File]::ReadAllText("$folder\metadata.json") | ConvertFrom-Json
    $last = @([System.IO.File]::ReadAllLines("$folder\collection_manifest.ndjson"))[-1] | ConvertFrom-Json
    Assert-True ($meta.outcome -eq 'complete' -and $meta.finished_utc -and $meta.schema_version -eq 1) 'metadata says how the run ended'
    Assert-True ($meta.case_id -eq 'C-1' -and $meta.operator -like 'A*B*') 'case and operator recorded' "$($meta.operator)"
    Assert-True ($last.action -eq 'collection_end' -and $last.sha256 -eq (Get-FileHash "$folder\metadata.json").Hash.ToLower()) 'the manifest seals metadata.json'

    Write-Host "`nLocked files" -ForegroundColor Cyan
    $names = 'Test-SourceFile', 'Test-Locked', 'Add-DiskFile', 'Add-ShadowFile', 'Add-LockedFiles', 'Copy-LockedEsentutl'
    & {
        . ([scriptblock]::Create((($functions | Where-Object { $_.Name -in $names } | ForEach-Object { $_.Extent.Text }) -join "`n")))
        function Invoke-Step { param($Action, $Category, $Command, $Target, $Script) $copied.Add($Command) }
        function Copy-ShadowPath { param($Src, $Rel) $t = Join-Path $outRoot "C\$Rel"; New-Item -ItemType Directory (Split-Path $t) -Force | Out-Null; [System.IO.File]::Copy($Src, $t) }
        function Write-Unreadable { param($Path, $Reason) $unread.Add($Path) }
        $copied = New-Object 'System.Collections.Generic.List[string]'; $unread = New-Object 'System.Collections.Generic.List[string]'
        $script:LockedFiles = New-Object 'System.Collections.Generic.List[string]'; $script:IsElevated = $true
        $outRoot = Join-Path $tmp 'locked-out'
        $paths = 'held.dat', 'gone.dat', 'free.dat' | ForEach-Object { Join-Path $tmp $_ }
        foreach ($p in $paths) { [System.IO.File]::WriteAllText($p, 'live', $utf8) }
        # The stand-in snapshot has the first file and not the second.
        $snap = @{ Root = Join-Path $tmp 'snap' }
        $inSnap = Join-Path $snap.Root $paths[0].Substring(3)
        New-Item -ItemType Directory (Split-Path $inSnap) -Force | Out-Null
        [System.IO.File]::WriteAllText($inSnap, 'from snapshot', $utf8)
        $held = $paths[0..1] | ForEach-Object { [System.IO.File]::Open($_, 'Open', 'ReadWrite', 'None') }
        try { foreach ($p in $paths) { Add-DiskFile -Source $p } } finally { $held | ForEach-Object { $_.Dispose() } }
        Assert-True ($script:LockedFiles.Count -eq 2 -and $copied.Count -eq 1) 'locked files are put aside, the rest copied' "aside $($script:LockedFiles.Count), copied $($copied.Count)"
        Add-LockedFiles $snap
        $got = Join-Path $outRoot "C\$($paths[0].Substring(3))"
        Assert-True ((Test-Path $got) -and [System.IO.File]::ReadAllText($got) -eq 'from snapshot') 'and taken from the shadow copy'
        Assert-True ($unread.Count -eq 1 -and $unread[0] -eq $paths[1]) 'one missing there is recorded' "$unread"
    }

    Write-Host "`nInterruption" -ForegroundColor Cyan
    # Stopping a pipeline from outside is what Ctrl+C does.
    $env:AE_TEST_WAIT = Join-Path $tmp 'waiting'
    $out = Join-Path $tmp 'stopped'
    $ps = [PowerShell]::Create()
    [void]$ps.AddScript("Set-ExecutionPolicy -Scope Process Bypass -Force; & '$stubbed' -Output '$out'")
    $async = $ps.BeginInvoke()
    $sw.Restart()
    while (-not (Test-Path $env:AE_TEST_WAIT) -and -not $async.IsCompleted -and $sw.Elapsed.TotalSeconds -lt 60) { Start-Sleep -Milliseconds 100 }
    $ps.Stop(); $ps.Dispose()
    $env:AE_TEST_WAIT = $null
    $folder = @(Get-ChildItem $out -Directory)[0]
    Assert-True ($folder -and (Get-Content "$($folder.FullName)\collection_manifest.ndjson" -Raw) -like '*collection_interrupted*') 'the interruption is recorded'
    $sealFile = "$($folder.FullName)\manifest.sha256"
    Assert-True ((Test-Path $sealFile) -and (Get-Content $sealFile -Raw).StartsWith((Get-FileHash "$($folder.FullName)\collection_manifest.ndjson" -Algorithm SHA256).Hash.ToLower())) 'an interrupted collection is sealed'

    Write-Host "`nStart-up" -ForegroundColor Cyan
    $clm = & $engine -NoProfile -ExecutionPolicy Bypass -Command "`$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; & '$stubbed' -Output '$tmp\clm'; exit `$LASTEXITCODE"
    Assert-True ($LASTEXITCODE -eq 3 -and "$clm" -like '*ConstrainedLanguage mode*' -and -not (Test-Path "$tmp\clm")) 'a restricted language mode is explained, exit code 3' "$clm"
}
finally {
    Set-Denied (Join-Path $source 'denied') $false
    $env:AE_TEST_SOURCE = $null; $env:AE_TEST_THROW = $null; $env:AE_TEST_WAIT = $null
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ''
if ($script:Failures) { Write-Host "$script:Failures test(s) failed" -ForegroundColor Red; exit 1 }
Write-Host 'All tests passed' -ForegroundColor Green
