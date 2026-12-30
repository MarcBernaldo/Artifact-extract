<#
.SYNOPSIS
    Artifact-extract - native, dependency-free DFIR artifact collector (Windows).
.DESCRIPTION
    Collects triage artifacts using only built-in Windows tooling and writes a
    self-describing collection (C\ volume layout + NDJSON manifest with a full
    chain of custody), then packs it into a single .zip. See README.md for the contract.
.NOTES
    Requires PowerShell 5.1+. Run elevated for full coverage; degrades gracefully otherwise.
#>
[CmdletBinding()]
param(
    [switch]$Disk,
    [switch]$Volatile,
    [switch]$Memory,
    [switch]$All,
    [ValidateSet('quick', 'full', 'ransomware', 'web', 'dc')]
    [string]$Profile = 'quick',
    [string]$Output = '',
    [switch]$Vss,
    [switch]$KeepFolder,
    [string]$Case = '',
    [string]$Operator = '',
    [switch]$Help
)

$ErrorActionPreference = 'Stop'
$script:CollectorVersion = '0.7.3'

if ($Help) {
    @"
Artifact-extract $script:CollectorVersion - native DFIR collector (Windows)

Usage: .\artifact-extract.ps1 [-Disk] [-Volatile] [-Memory] [-All]
                              [-Profile quick|full|ransomware|web|dc] [-Output <path>] [-Vss]
                              [-KeepFolder] [-Case <id>] [-Operator <name>]

  (no flags)   live captures, then disk       -Volatile   live captures only
  -Disk        disk artifacts only             -Memory     memory image (stub in v1)
  -All         disk + volatile + memory        -Profile    collection depth
  -Profile adds to quick: full everything; ransomware server access, WMI and error reports;
               web IIS logs; dc server access
  -Output      destination root               -KeepFolder keep the uncompressed folder
               (default: <script dir>\result)
  -Vss         also collect the key forensic set from every EXISTING shadow copy
               (historical versions) into VSS1\, VSS2\... - can be large
  -Case        case or ticket number          -Operator   who is collecting
               (both only recorded in metadata.json)
  -Help        this message

Output is packed into <host>_windows_<UTC>.zip (+ .sha256) in the destination root,
which defaults to a 'result' folder next to this script.

Exit codes: 0 completed, 1 could not start, 2 completed with gaps (see the manifest),
            3 PowerShell is in a restricted language mode.
"@ | Write-Host
    return
}

# Under an application control policy an unapproved script runs in Constrained Language
# Mode, where the .NET calls this collector is built on are refused. Nothing below could
# work, so say what is wrong instead of dying on an obscure error with no output at all.
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Host "Artifact-extract cannot run: PowerShell is in $($ExecutionContext.SessionState.LanguageMode) mode."
    Write-Host 'An application control policy (WDAC / AppLocker) is restricting this script.'
    Write-Host 'Allow the script by hash (see SHA256SUMS) or by signature and run it again. Nothing was collected.'
    exit 3
}

# --- Category resolution (default = volatile + disk; naming any selects only those) -------------
if ($All) { $Disk = $true; $Volatile = $true; $Memory = $true }
if (-not ($Disk -or $Volatile -or $Memory)) { $Disk = $true; $Volatile = $true }

# --- Environment / clock ------------------------------------------------------------
$script:StartUtc   = (Get-Date).ToUniversalTime()
$script:RunTime    = [System.Diagnostics.Stopwatch]::StartNew()
$script:ClockOffset = 0
# Durations come from a monotonic timer, never from subtracting wall clocks: a time
# service correcting a skewed host, or a virtual machine syncing to its hypervisor,
# can move the clock mid-collection and turn every elapsed figure into nonsense.
$script:Clock      = [System.Diagnostics.Stopwatch]::StartNew()
$stamp             = $script:StartUtc.ToString('yyyyMMddTHHmmssZ')
$hostName          = $env:COMPUTERNAME
$utcOffset         = [System.TimeZoneInfo]::Local.GetUtcOffset((Get-Date)).ToString()
$identity          = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal         = New-Object Security.Principal.WindowsPrincipal($identity)
$script:IsElevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# A damaged WMI service hangs a query rather than failing it, so every one gets a limit.
$PSDefaultParameterValues['Get-CimInstance:OperationTimeoutSec'] = 120
$PSDefaultParameterValues['Invoke-CimMethod:OperationTimeoutSec'] = 300

# Most of the collection shells out to built-in tools (reg, wevtutil, esentutl).
# A packaged/sandboxed host (e.g. the Microsoft Store build of PowerShell) blocks that,
# which would silently reduce the collection to file copies only - so probe it up front.
$script:CanRunNative = $false
try {
    & cmd.exe /c exit 0 2>&1 | Out-Null
    $script:CanRunNative = ($LASTEXITCODE -eq 0)
}
catch { $script:CanRunNative = $false }
$script:IsPackagedHost = ([System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName -like '*\WindowsApps\*')

# --- Output layout ------------------------------------------------------------------
# Default destination: a 'result' folder next to this script (not the current directory),
# so the collection lands with the tool wherever it was copied to.
if (-not $Output) {
    $base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $Output = Join-Path $base 'result'
}
$outRoot = [System.IO.Path]::GetFullPath((Join-Path $Output ("{0}_windows_{1}" -f $hostName, $stamp)))
try {
    New-Item -ItemType Directory -Path $Output -Force | Out-Null
    # No -Force for the leaf: it would accept a folder somebody else put there first, and
    # write the collection into something whose contents and permissions are not ours.
    New-Item -ItemType Directory -Path $outRoot | Out-Null
}
catch {
    Write-Host "Cannot create $outRoot : $($_.Exception.Message)"
    exit 1
}

$script:ManifestPath = Join-Path $outRoot 'collection_manifest.ndjson'
$script:LogPath      = Join-Path $outRoot 'collection.log'
$script:Utf8NoBom    = New-Object System.Text.UTF8Encoding($false)
$script:Counters     = [ordered]@{ ok = 0; error = 0; skipped = 0; degraded = 0; bytes = 0 }
$script:FinalArtifact = $outRoot
$script:Incomplete   = $false      # something other than a single step fell short
$script:FinalHash    = $null
$script:NativeError  = ''          # stderr of the last native tool, for the manifest
$script:AclSupported = $true
$script:FreeReserve  = 512MB       # never fill the destination volume to the last byte
# relative path -> SHA-256 at capture time; the archive is checked against it before the
# working folder is deleted.
$script:Hashes = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)

# --- Logging helpers ----------------------------------------------------------------
function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $Level, $Message
    # Tolerate a missing log dir (e.g. after the working folder is packed and removed).
    try { [System.IO.File]::AppendAllText($script:LogPath, $line + "`n", $script:Utf8NoBom) } catch { }
    try { Write-Host $line } catch { }
}

function Write-Manifest {
    param(
        [string]$Action, [string]$Command, [string]$Target, [string]$Category,
        $ExitCode, [long]$Bytes, [string]$Sha256, [int]$DurationMs, [string]$Status,
        [string]$Message, $StartUtc, $SourceTimes
    )
    # Paths are recorded relative to the collection root. A target from outside it would
    # throw on Substring, so it is kept whole rather than costing us the manifest line.
    $rel = $null
    if ($Target) {
        $rel = if ($Target.StartsWith($outRoot, [StringComparison]::OrdinalIgnoreCase)) {
            $Target.Substring($outRoot.Length)
        }
        else { $Target }
        $rel = $rel.TrimStart('\', '/').Replace('\', '/')
    }
    $now = (Get-Date).ToUniversalTime()
    if (-not $StartUtc) { $StartUtc = $now }
    $obj = [ordered]@{
        ts_utc      = $now.ToString('yyyy-MM-ddTHH:mm:ssZ')
        start_utc   = $StartUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
        action      = $Action
        command     = $Command
        target      = $rel
        category    = $Category
        exit_code   = $ExitCode
        bytes       = $Bytes
        sha256      = if ($Sha256) { $Sha256 } else { $null }
        duration_ms = $DurationMs
        status      = $Status
    }
    # A copy keeps the modification time at best, so the original ones are written down.
    if ($SourceTimes) { foreach ($k in $SourceTimes.Keys) { $obj[$k] = $SourceTimes[$k] } }
    if ($Message) { $obj.message = $Message }
    # This runs outside Invoke-Step's own try/catch, so a transient lock on the manifest
    # would otherwise abandon every remaining step in the calling module.
    try {
        $json = ($obj | ConvertTo-Json -Compress -Depth 4)
        [System.IO.File]::AppendAllText($script:ManifestPath, $json + "`n", $script:Utf8NoBom)
    }
    catch { Write-Log "  manifest write failed for '$Action': $($_.Exception.Message)" 'WARN' }
    if ($script:Counters.Contains($Status)) { $script:Counters[$Status]++ }
    $script:Counters.bytes += $Bytes
    if ($rel -and $Sha256) { $script:Hashes[$rel] = $Sha256 }
    # The stopwatch does not move when somebody sets the clock, so it gives that away.
    $moved = [int](($now - $script:StartUtc).TotalSeconds - $script:RunTime.Elapsed.TotalSeconds) - $script:ClockOffset
    if ([math]::Abs($moved) -gt 2) {
        $script:ClockOffset += $moved
        Write-Manifest -Action 'clock_change' -Command 'clock against stopwatch' -Target $null -Category 'meta' `
            -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'degraded' `
            -Message "the system clock moved $moved s during the collection; times before and after this line are not comparable"
        Write-Log "  the system clock moved $moved s during the collection" 'WARN'
    }
}

# --- Native tools -------------------------------------------------------------------
# Every external program goes through Invoke-Native. Redirecting stderr with 2>&1 under a
# Stop preference makes Windows PowerShell throw on the first line a tool writes there,
# and it may kill the tool before it finishes: the same command could then be recorded
# with its real exit code or with -1 depending on timing. Here stderr is only text, the
# exit code decides, and nothing can hang the collection.

# Quote one argument the way the Microsoft C runtime parses a command line.
function ConvertTo-NativeArgument {
    param([string]$Value)
    if ($Value -ne '' -and $Value -notmatch '[\s"]') { return $Value }
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

# System32 first: a bare name would also be looked up in the current directory.
function Resolve-NativeTool {
    param([string]$Name)
    $path = Join-Path ([Environment]::SystemDirectory) $Name
    if ([System.IO.File]::Exists($path)) { return $path }
    $cmd = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    throw "$Name not found on this system"
}

function Invoke-Native {
    param(
        [Parameter(Mandatory)][string]$Exe,
        [string[]]$Arguments = @(),
        [int]$TimeoutSec = 300,
        # For tools where a non-zero exit is a normal answer (an absent registry key).
        [switch]$IgnoreExitCode
    )
    $global:LASTEXITCODE = $null
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Resolve-NativeTool $Exe
    $psi.Arguments = (@($Arguments | ForEach-Object { ConvertTo-NativeArgument $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    try {
        # Both pipes are drained at once; reading them in turn deadlocks when one fills.
        $out = $p.StandardOutput.ReadToEndAsync()
        $err = $p.StandardError.ReadToEndAsync()
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        # Short waits, so that Ctrl+C is honoured while a tool runs.
        while (-not $p.WaitForExit(200)) {
            if ($sw.Elapsed.TotalSeconds -ge $TimeoutSec) { throw "$Exe timed out after ${TimeoutSec}s and was stopped" }
        }
        # A child that inherited the pipes can hold them open after the tool is gone.
        [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($out, $err), 5000)
        $stdout = if ($out.IsCompleted) { $out.Result } else { '' }
        $stderr = if ($err.IsCompleted) { $err.Result } else { '' }
        $script:NativeError = (@($stderr -split '\r?\n' | Where-Object { $_.Trim() }) | Select-Object -First 1)
        $global:LASTEXITCODE = if ($IgnoreExitCode) { 0 } else { $p.ExitCode }
        return [pscustomobject]@{ ExitCode = $p.ExitCode; StdOut = $stdout; StdErr = $stderr }
    }
    finally {
        try { if (-not $p.HasExited) { $p.Kill() } } catch { }
        $p.Dispose()
    }
}

# Capture a tool's output, diagnostics included, into a text file.
function Save-NativeOutput {
    param([string]$Path, [string]$Exe, [string[]]$Arguments = @(), [switch]$Append,
        [switch]$IgnoreExitCode, [int]$TimeoutSec = 300)
    $r = Invoke-Native -Exe $Exe -Arguments $Arguments -TimeoutSec $TimeoutSec -IgnoreExitCode:$IgnoreExitCode
    ($r.StdOut + $r.StdErr) | Out-File -FilePath $Path -Append:$Append -Encoding UTF8
}

# --- Paths --------------------------------------------------------------------------
# Windows refuses paths over 260 characters unless they carry this prefix, and a deep
# profile folder plus the collection's own root gets there easily.
function ConvertTo-LongPath {
    param([string]$Path)
    if ($Path -match '^[A-Za-z]:\\') { return '\\?\' + $Path }
    if ($Path -match '^\\\\[^?.]') { return '\\?\UNC' + $Path.Substring(1) }
    return $Path
}

function Get-FileDigest {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [System.IO.File]::OpenRead((ConvertTo-LongPath $Path))
        try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '').ToLower() }
        finally { $stream.Dispose() }
    }
    finally { $sha.Dispose() }
}

# --- Destination: free space and permissions ----------------------------------------
# $null when it cannot be told (a network share), in which case nothing is refused.
function Get-FreeBytes {
    try { return ([System.IO.DriveInfo](Split-Path -Qualifier $outRoot)).AvailableFreeSpace }
    catch { return $null }
}

function Assert-FreeSpace {
    param([long]$Bytes = 0)
    $free = Get-FreeBytes
    if ($null -ne $free -and $free -lt ($Bytes + $script:FreeReserve)) {
        throw ("not enough free space at the destination: {0:N0} MB needed, {1:N0} MB free ({2:N0} MB kept in reserve)" -f `
            ($Bytes / 1MB), ($free / 1MB), ($script:FreeReserve / 1MB))
    }
}

# The collection holds SAM, SECURITY and every user's hive, so it must not inherit the
# permissions of whatever folder it lands in. Administrators and SYSTEM only, plus the
# operator when not elevated (who could not read the result otherwise).
function Protect-OutputPath {
    param([string]$Path)
    if (-not $script:AclSupported) { return }
    try {
        if ([System.IO.Directory]::Exists($Path)) {
            $acl = New-Object System.Security.AccessControl.DirectorySecurity
            $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        }
        else {
            $acl = New-Object System.Security.AccessControl.FileSecurity
            $inherit = [System.Security.AccessControl.InheritanceFlags]::None
        }
        $acl.SetAccessRuleProtection($true, $false)
        $sids = @('S-1-5-18', 'S-1-5-32-544')
        if (-not $script:IsElevated) { $sids += $identity.User.Value }
        foreach ($sid in $sids) {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                        (New-Object System.Security.Principal.SecurityIdentifier($sid)),
                        [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit,
                        [System.Security.AccessControl.PropagationFlags]::None,
                        [System.Security.AccessControl.AccessControlType]::Allow)))
        }
        Set-Acl -LiteralPath $Path -AclObject $acl
    }
    catch {
        # FAT/exFAT media and some shares have no permissions to set.
        $script:AclSupported = $false
        Write-Log "  output permissions could not be restricted: $($_.Exception.Message)" 'WARN'
        Write-Manifest -Action 'output_acl' -Command 'restrict output permissions' -Target $null -Category 'meta' `
            -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'degraded' `
            -Message "output is readable by anyone with access to the destination: $($_.Exception.Message)"
    }
}

# Run a step that is expected to produce $Target, hash it, and record the manifest line.
function Invoke-Step {
    param(
        [Parameter(Mandatory)][string]$Action,
        [Parameter(Mandatory)][string]$Command,
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][scriptblock]$Script,
        # Exit codes that are an expected condition rather than a failure (a fallback
        # handles them), so they never inflate the error count.
        [int[]]$BenignExitCodes = @(),
        # The file being copied, to record its own timestamps.
        [string]$Source = ''
    )
    $startUtc = (Get-Date).ToUniversalTime()
    $times = $null
    if ($Source) {
        try {
            $info = New-Object System.IO.FileInfo((ConvertTo-LongPath $Source))
            $f = 'yyyy-MM-ddTHH:mm:ss.fffffffZ'
            $times = [ordered]@{ source_created_utc = $info.CreationTimeUtc.ToString($f)
                source_modified_utc = $info.LastWriteTimeUtc.ToString($f); source_accessed_utc = $info.LastAccessTimeUtc.ToString($f) }
        }
        catch { }
    }
    [void][System.IO.Directory]::CreateDirectory((ConvertTo-LongPath ([System.IO.Path]::GetDirectoryName($Target))))

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $status = 'ok'; $message = $null; $exit = $null
    try {
        $global:LASTEXITCODE = 0
        $script:NativeError = ''
        if ($Category -eq 'disk') { Assert-FreeSpace }
        & $Script | Out-Null
        if ($LASTEXITCODE -is [int]) { $exit = $LASTEXITCODE }
        if ($exit -and $exit -ne 0) {
            if ($BenignExitCodes -contains $exit) {
                $status = 'degraded'; $message = "exit code $exit (expected; handled by fallback)"
            }
            else {
                # Without elevation, a privileged step failing is expected degradation, not an error.
                $status = if ($script:IsElevated) { 'error' } else { 'degraded' }
                $message = "exit code $exit"
                if ($script:NativeError) { $message += ": $script:NativeError" }
            }
        }
    }
    catch {
        # A native tool never lands here with its exit code: it has none if it could not
        # start or was stopped, so a zero would only be the initial value.
        if ($LASTEXITCODE -is [int] -and $LASTEXITCODE -ne 0) { $exit = $LASTEXITCODE }
        $status = if ($script:IsElevated) { 'error' } else { 'degraded' }
        $message = $_.Exception.Message
    }
    $sw.Stop()

    $bytes = 0L; $sha = $null
    if ([System.IO.File]::Exists((ConvertTo-LongPath $Target))) {
        # A hashing failure degrades the step, it never aborts the run.
        try {
            $bytes = (New-Object System.IO.FileInfo((ConvertTo-LongPath $Target))).Length
            if ($bytes -gt 0) { $sha = Get-FileDigest $Target }
        }
        catch {
            if ($status -eq 'ok') { $status = 'degraded'; $message = "hash failed: $($_.Exception.Message)" }
        }
        # An empty file is not a collected artifact. Without this, 'ok' would cover a
        # zero-byte export with no hash, and an analyst filtering on ok would trust it.
        if ($bytes -eq 0 -and $status -eq 'ok') {
            $status = 'degraded'; $message = 'no output produced'
        }
    }
    elseif ($status -eq 'ok') {
        $status = 'degraded'; $message = 'no output produced'
    }

    Write-Manifest -Action $Action -Command $Command -Target $Target -Category $Category `
        -ExitCode $exit -Bytes $bytes -Sha256 $sha -DurationMs ([int]$sw.ElapsedMilliseconds) `
        -Status $status -Message $message -StartUtc $startUtc -SourceTimes $times
    if ($status -ne 'ok') { Write-Log "  $Action -> $status$(if($message){": $message"})" 'WARN' }
}

# ==================================================================================
#  Collection modules
# ==================================================================================

# Probe a built-in tool once. Security software commonly blocks these specific binaries,
# and finding that out up front avoids hundreds of identical failures in the manifest.
function Test-BuiltinTool {
    param([string]$Exe, [string[]]$ProbeArgs, [string]$Purpose)
    try {
        if ((Invoke-Native -Exe $Exe -Arguments $ProbeArgs -TimeoutSec 60).ExitCode -eq 0) { return $true }
    }
    catch { }
    Write-Log "  $Exe cannot be run here - $Purpose" 'WARN'
    Write-Manifest -Action 'tool_unavailable' -Command "$Exe $($ProbeArgs -join ' ')" -Target $null `
        -Category 'meta' -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'degraded' `
        -Message "$Exe could not be launched (blocked by security software?); $Purpose"
    return $false
}

# Record something that exists but could not be read. "Not there" and "could not look"
# are different findings, and only the first one may pass without a trace.
function Write-Unreadable {
    param([string]$Path, [string]$Reason)
    $status = if ($script:IsElevated) { 'error' } else { 'degraded' }
    # Say where it is on the volume, not where the shadow copy happens to be mounted.
    foreach ($d in @($script:Snapshots.Keys)) {
        $mount = $script:Snapshots[$d].Root.TrimEnd('\')
        if ($Path.StartsWith($mount, [StringComparison]::OrdinalIgnoreCase)) { $Path = "${d}:" + $Path.Substring($mount.Length) }
    }
    Write-Manifest -Action 'source_unreadable' -Command "read $Path" -Target $null -Category 'disk' `
        -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status $status -Message $Reason
    Write-Log "  cannot read $Path : $Reason" 'WARN'
}

function Test-SourceFile {
    param([string]$Path)
    try { return -not ([System.IO.File]::GetAttributes((ConvertTo-LongPath $Path)) -band [System.IO.FileAttributes]::Directory) }
    catch [System.IO.FileNotFoundException] { return $false }
    catch [System.IO.DirectoryNotFoundException] { return $false }
    catch { Write-Unreadable -Path $Path -Reason $_.Exception.GetBaseException().Message; return $false }
}

# Every file under a directory. The walk is done one directory at a time because the
# built-in recursive enumeration throws at the first one it cannot open and discards the
# rest. Junctions are not followed: they lead out of the tree (or out of the snapshot).
function Get-TreeFiles {
    param([string]$Root, [string[]]$Pattern = '*')
    $Root = $Root.TrimEnd('\')
    $long = ConvertTo-LongPath $Root
    if (-not [System.IO.Directory]::Exists($long)) { return }
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($long)
    while ($pending.Count -gt 0) {
        $dir = $pending.Pop()
        $files = @(); $subdirs = @()
        try {
            $files = foreach ($p in $Pattern) { [System.IO.Directory]::GetFiles($dir, $p) }
            $subdirs = [System.IO.Directory]::GetDirectories($dir)
        }
        catch { Write-Unreadable -Path ($Root + $dir.Substring($long.Length)) -Reason $_.Exception.GetBaseException().Message }
        foreach ($sub in $subdirs) {
            $isLink = $false
            try { $isLink = [bool]([System.IO.File]::GetAttributes($sub) -band [System.IO.FileAttributes]::ReparsePoint) } catch { }
            if ($isLink) {
                Write-Manifest -Action 'link_not_followed' -Command "enumerate $($Root + $sub.Substring($long.Length))" -Target $null -Category 'disk' `
                    -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'skipped' -Message 'junction or symbolic link'
            }
            else { $pending.Push($sub) }
        }
        foreach ($f in $files) { $Root + $f.Substring($long.Length) }
    }
}

function Copy-SourceFile {
    param([string]$Source, [string]$Target)
    $from = ConvertTo-LongPath $Source
    Assert-FreeSpace -Bytes (New-Object System.IO.FileInfo($from)).Length
    [System.IO.File]::Copy($from, (ConvertTo-LongPath $Target), $true)
}

# --- Where the files of a volume are read from --------------------------------------
# While a volume has an entry here, everything asked of it comes out of that shadow copy:
# nothing is locked in there, and every file is from the same instant, so a database
# matches its log and a hive its transactions. Callers always name the live path.
$script:Snapshots = @{}            # drive letter -> @{ Root; Link; Cim }

function Resolve-Source {
    param([string]$Path)
    $snap = $script:Snapshots[$Path.Substring(0, 1).ToUpper()]
    if ($snap) { return $snap.Root.TrimEnd('\') + $Path.Substring(2) }
    return $Path
}

# C:\x -> <collection>\C\x
function Get-CollectionPath {
    param([string]$Path)
    return Join-Path $outRoot ($Path.Substring(0, 1).ToUpper() + $Path.Substring(2))
}

function Test-Collected {
    param([string]$Path)
    return [System.IO.File]::Exists((ConvertTo-LongPath (Get-CollectionPath $Path)))
}

function Test-Locked {
    param([string]$Path)
    try { [System.IO.File]::Open((ConvertTo-LongPath $Path), 'Open', 'Read', 'ReadWrite, Delete').Dispose(); return $false }
    catch {
        # ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION. Anything else is left to the copy
        # itself, which records the reason.
        return $_.Exception.GetBaseException().HResult -in -2147024864, -2147024863
    }
}

# Collect one file, named by its live path. What is already there is never overwritten.
function Add-DiskFile {
    param([Parameter(Mandatory)][string]$Source)
    if ($Source -notmatch '^[A-Za-z]:\\') { return }
    $real = Resolve-Source $Source
    if ((Test-Collected $Source) -or -not (Test-SourceFile $real)) { return }
    $target = Get-CollectionPath $Source
    if ($real -ne $Source) {
        Invoke-Step -Action 'vss_copy' -Category 'disk' -Command "vss copy `"$Source`"" -Target $target -Source $real `
            -Script { Copy-SourceFile -Source $real -Target $target }
    }
    elseif ($script:IsElevated -and (Test-Locked $Source)) {
        # No snapshot of our own, but esentutl can make one for a single file.
        Invoke-Step -Action 'esentutl_copy' -Category 'disk' -Command "esentutl /y /vss `"$Source`"" -Target $target -Source $Source `
            -Script { Invoke-Native -Exe 'esentutl.exe' -Arguments '/y', '/vss', $Source, '/d', $target -TimeoutSec 900 }
    }
    else {
        Invoke-Step -Action 'file_copy' -Category 'disk' -Command "copy `"$Source`"" -Target $target -Source $Source `
            -Script { Copy-SourceFile -Source $Source -Target $target }
    }
}

# Collect every file under a directory tree. A filter keeps the collection to the artifact
# itself where the surrounding tree is large (deleted-file indexes, browser caches).
function Add-DiskTree {
    param([Parameter(Mandatory)][string]$Root, [string[]]$Filter = '*')
    if ($Root -notmatch '^[A-Za-z]:\\') { return }
    $real = Resolve-Source $Root
    foreach ($file in (Get-TreeFiles -Root $real -Pattern $Filter)) { Add-DiskFile -Source ($Root + $file.Substring($real.Length)) }
}

# A hive and its transaction logs, which only make sense together. One already saved by
# reg.exe is complete and has none: logs of another moment would only confuse a parser.
function Add-Hive {
    param([Parameter(Mandatory)][string]$Path)
    if (Test-Collected $Path) { return }
    foreach ($ext in '', '.LOG1', '.LOG2') { Add-DiskFile -Source ($Path + $ext) }
}

# --- Volumes and profiles -----------------------------------------------------------
$script:SystemLetter = $env:SystemDrive.Substring(0, 1).ToUpper()

# Letters of the local NTFS volumes, the system one first. The one being written to is left
# out unless it is the system's: normally it is the investigator's own disk.
function Get-LocalVolumes {
    $script:SystemLetter
    $outLetter = $outRoot.Substring(0, 1).ToUpper()
    foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
        $letter = $d.Name.Substring(0, 1).ToUpper()
        if ($d.DriveType -ne 'Fixed' -or $letter -eq $script:SystemLetter) { continue }
        $why = if ($letter -eq $outLetter) { 'the collection is being written to it' }
        elseif (-not $d.IsReady) { 'not ready (locked by BitLocker, or not formatted)' }
        elseif ($d.DriveFormat -ne 'NTFS') { "its file system is $($d.DriveFormat), not NTFS" }
        if (-not $why) { $letter; continue }
        Write-Manifest -Action 'volume_skipped' -Command "volume ${letter}:" -Target $null -Category 'disk' `
            -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'skipped' -Message $why
        Write-Log "  volume ${letter}: skipped - $why"
    }
}

# Profile folders, from the registry and from disk: the registry knows the ones that were
# moved to another place, the disk the ones whose account was deleted.
function Get-UserProfiles {
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $found = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $folders = @("$env:SystemDrive\Users")
    try { $folders += (Get-ItemProperty -LiteralPath $key -ErrorAction Stop).ProfilesDirectory } catch { }
    foreach ($k in @(Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue)) {
        $dir = [Environment]::ExpandEnvironmentVariables([string]$k.GetValue('ProfileImagePath')).TrimEnd('\')
        if ($dir -match '^[A-Za-z]:\\' -and $found.Add($dir)) { $dir }
    }
    foreach ($f in ($folders | Where-Object { $_ } | Select-Object -Unique)) {
        # 'All Users' and 'Default User' are links to folders collected under their own name.
        foreach ($d in @(Get-ChildItem -LiteralPath $f -Directory -Force -ErrorAction SilentlyContinue)) {
            if (-not ($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and $found.Add($d.FullName)) { $d.FullName }
        }
    }
}

# --- The collection's own shadow copy (elevated only) -------------------------------
# Without one: 'reg save' for the loaded hives, wevtutil for the event logs and
# 'esentutl /y /vss' for each other file that turns out to be locked.
$script:VssDiag = ''

# Create a ClientAccessible shadow copy of a volume and expose it as a usable path.
# CIM is used deliberately: Get-WmiObject does not exist in PowerShell 7, so the WMI
# variant silently failed there. Returns @{ Root; Link; Cim } or $null, reason in $script:VssDiag.
function New-ShadowSnapshot {
    param([string]$Letter)
    $script:VssDiag = ''
    try {
        $svc = Get-Service VSS -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Running') { try { Start-Service VSS -ErrorAction Stop } catch { } }

        $r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create `
            -Arguments @{ Volume = "${Letter}:\"; Context = 'ClientAccessible' } -ErrorAction Stop
        if ($null -eq $r) { $script:VssDiag = 'Create returned nothing'; return $null }
        if ($r.ReturnValue -ne 0) {
            $script:VssDiag = "Win32_ShadowCopy.Create ReturnValue=$($r.ReturnValue)"
            return $null
        }
        $sc = Get-CimInstance Win32_ShadowCopy -ErrorAction Stop | Where-Object { $_.ID -eq $r.ShadowID }
        if (-not $sc -or -not $sc.DeviceObject) {
            $script:VssDiag = 'shadow copy created but DeviceObject missing'
            return $null
        }
        $device = $sc.DeviceObject
        # Preferred: symlink the device so ordinary path APIs work.
        $link = Mount-ShadowDevice $device
        if ($link) { return @{ Root = $link; Link = $link; Cim = $sc } }
        # Fallback: address the device path directly (.NET handles \\?\GLOBALROOT paths).
        $script:VssDiag = 'mklink failed; using raw device path'
        return @{ Root = $device; Link = $null; Cim = $sc }
    }
    catch {
        $script:VssDiag = $_.Exception.Message
        return $null
    }
}

function Remove-ShadowSnapshot {
    param($Snap)
    if (-not $Snap) { return }
    Dismount-ShadowDevice $Snap.Link
    try { if ($Snap.Cim) { Remove-CimInstance -InputObject $Snap.Cim -ErrorAction SilentlyContinue } } catch { }
}

# --- Raw NTFS metafile extraction ($MFT, $J, $LogFile) -------------------------------
# NTFS metadata files cannot be copied with file APIs, not even out of a shadow copy.
# The volume is opened raw, the boot sector gives the MFT location, and MFT record 0
# describes where the $MFT itself lives on disk as a list of data runs.

# Raw volume reads must be sector aligned, so read around the requested range and slice.
function Read-RawBytes {
    param($Vol, [long]$Offset, [int]$Count)
    $sec = $Vol.BytesPerSector
    $start = [long]([math]::Floor($Offset / $sec) * $sec)
    $delta = [int]($Offset - $start)
    $span = [int]([math]::Ceiling(($delta + $Count) / [double]$sec) * $sec)
    $buf = New-Object byte[] $span
    $Vol.Stream.Position = $start
    $got = 0
    while ($got -lt $span) {
        $n = $Vol.Stream.Read($buf, $got, $span - $got)
        if ($n -le 0) { break }
        $got += $n
    }
    $out = New-Object byte[] $Count
    $copy = [math]::Min($Count, [math]::Max(0, $got - $delta))
    if ($copy -gt 0) { [Array]::Copy($buf, $delta, $out, 0, $copy) }
    return $out
}

function Open-NtfsVolume {
    param([string]$Path = '\\.\C:')
    $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    $boot = New-Object byte[] 512
    $null = $fs.Read($boot, 0, 512)
    if ([System.Text.Encoding]::ASCII.GetString($boot, 3, 4) -ne 'NTFS') {
        $fs.Dispose(); throw "$Path is not an NTFS volume"
    }
    $bps = [BitConverter]::ToUInt16($boot, 0x0B)
    # Over 64 KB per cluster the byte is an exponent: 0xF8 is 2^8 sectors.
    $spc = [int]$boot[0x0D]
    if ($spc -gt 128) { $spc = [int][math]::Pow(2, 256 - $spc) }
    # Clusters per MFT record is a signed byte; reinterpret the bits rather than casting
    # (PowerShell converts the value, so [sbyte]246 throws instead of yielding -10).
    $cpr = [int]$boot[0x40]
    if ($cpr -gt 127) { $cpr = $cpr - 256 }
    if ($cpr -lt 0) { $recSize = [int][math]::Pow(2, - $cpr) } else { $recSize = $cpr * $spc * $bps }
    return @{
        Stream = $fs; BytesPerSector = $bps; SectorsPerCluster = $spc
        ClusterSize = ($bps * $spc); RecordSize = $recSize
        MftOffset = ([BitConverter]::ToInt64($boot, 0x30) * $bps * $spc)
        MftRuns = @()       # where the $MFT itself is, once known
    }
}

# Every 512-byte stride of a record ends in a check value, with the bytes it displaced
# kept in the update sequence array. One that does not match was being written while read.
function Invoke-NtfsFixup {
    param([byte[]]$Record)
    $usaOff = [BitConverter]::ToUInt16($Record, 4)
    $usaCnt = [BitConverter]::ToUInt16($Record, 6)
    if ($usaCnt -lt 2 -or $usaOff + (2 * $usaCnt) -gt $Record.Length) { throw 'damaged MFT record: bad update sequence array' }
    $stride = [int]($Record.Length / ($usaCnt - 1))
    for ($i = 1; $i -lt $usaCnt; $i++) {
        $end = ($i * $stride) - 2
        $src = $usaOff + ($i * 2)
        if ($Record[$end] -ne $Record[$usaOff] -or $Record[$end + 1] -ne $Record[$usaOff + 1]) {
            throw "torn or damaged MFT record: check value mismatch in sector $i"
        }
        $Record[$end] = $Record[$src]; $Record[$end + 1] = $Record[$src + 1]
    }
    return $Record
}

# Decode the run list of a non-resident attribute, by default $DATA: each run is a relative
# cluster offset + length. A fragmented one is split over several records, each piece
# starting at its own virtual cluster; only the first carries the real size.
function Get-NtfsDataRuns {
    param([byte[]]$Record, [string]$StreamName = '', [uint32]$Type = 0x80, [long]$StartVcn = 0)
    $pos = [BitConverter]::ToUInt16($Record, 0x14)
    while ($pos -ge 0 -and $pos -lt $Record.Length - 8) {
        $found = [BitConverter]::ToUInt32($Record, $pos)
        # [uint32]::MaxValue, not 0xFFFFFFFF: PowerShell reads that literal as Int32 -1,
        # which never matches the UInt32 and would run the scan past the attribute list.
        if ($found -eq [uint32]::MaxValue) { break }
        $len = [int][BitConverter]::ToUInt32($Record, $pos + 4)
        if ($len -le 0) { break }
        if ($found -eq $Type) {
            $nameLen = [int]$Record[$pos + 9]
            $name = ''
            if ($nameLen -gt 0) {
                $name = [System.Text.Encoding]::Unicode.GetString($Record, $pos + [BitConverter]::ToUInt16($Record, $pos + 10), $nameLen * 2)
            }
            if ($name -eq $StreamName -and $Record[$pos + 8] -eq 1 -and [BitConverter]::ToInt64($Record, $pos + 0x10) -eq $StartVcn) {
                $p = $pos + [BitConverter]::ToUInt16($Record, $pos + 0x20)
                $runs = @(); $lcn = 0L
                while ($p -lt $Record.Length -and $Record[$p] -ne 0) {
                    $h = $Record[$p]; $p++
                    $lenSize = $h -band 0x0F
                    $offSize = ($h -shr 4) -band 0x0F
                    $count = 0L
                    for ($i = 0; $i -lt $lenSize; $i++) { $count = $count -bor ([long]$Record[$p + $i] -shl (8 * $i)) }
                    $p += $lenSize
                    if ($offSize -eq 0) {
                        $runs += , @{ Lcn = -1L; Clusters = $count }   # sparse
                    }
                    else {
                        $rel = 0L
                        for ($i = 0; $i -lt $offSize; $i++) { $rel = $rel -bor ([long]$Record[$p + $i] -shl (8 * $i)) }
                        $signBit = 1L -shl ((8 * $offSize) - 1)
                        if ($rel -band $signBit) { $rel = $rel - (1L -shl (8 * $offSize)) }
                        $p += $offSize
                        $lcn += $rel
                        $runs += , @{ Lcn = $lcn; Clusters = $count }
                    }
                }
                return @{ Runs = $runs; RealSize = [BitConverter]::ToInt64($Record, $pos + 0x30) }
            }
        }
        $pos += $len
    }
    return $null
}

# Read one MFT record. The $MFT is itself a file in pieces, so once its runs are known a
# record is located through them; until then it can only be in the first piece.
function Read-MftRecord {
    param($Vol, [long]$Number)
    $offset = $Vol.MftOffset + ($Number * $Vol.RecordSize)
    if ($Vol.MftRuns.Count -gt 0) {
        $offset = -1L
        $inside = $Number * $Vol.RecordSize
        foreach ($run in $Vol.MftRuns) {
            $size = [long]$run.Clusters * $Vol.ClusterSize
            if ($inside -lt $size) { $offset = ([long]$run.Lcn * $Vol.ClusterSize) + $inside; break }
            $inside -= $size
        }
        if ($offset -lt 0) { throw "MFT record $Number lies outside the known part of the MFT" }
    }
    # On a live volume a record can be caught half written; a moment later it is whole.
    for ($try = 1; ; $try++) {
        $rec = Read-RawBytes -Vol $Vol -Offset $offset -Count $Vol.RecordSize
        if ([System.Text.Encoding]::ASCII.GetString($rec, 0, 4) -ne 'FILE') { throw "MFT record $Number is not a FILE record" }
        try { return , (Invoke-NtfsFixup -Record $rec) }
        catch { if ($try -ge 3) { throw }; Start-Sleep -Milliseconds 50 }
    }
}

# Read the clusters of a run list into memory. Only for small things: attribute lists.
function Read-NtfsRuns {
    param($Vol, $Data)
    if ($Data.RealSize -gt 16MB) { throw "attribute list of $($Data.RealSize) bytes" }
    $out = New-Object System.IO.MemoryStream
    foreach ($run in $Data.Runs) {
        $bytes = Read-RawBytes -Vol $Vol -Offset ([long]$run.Lcn * $Vol.ClusterSize) -Count ([int]($run.Clusters * $Vol.ClusterSize))
        $out.Write($bytes, 0, $bytes.Length)
    }
    $out.SetLength($Data.RealSize)
    return , $out.ToArray()
}

# The $ATTRIBUTE_LIST of a record, or $null: it exists when the attributes did not fit in
# one record, and says in which other record each piece is.
function Get-NtfsAttributeList {
    param($Vol, [byte[]]$Record)
    $pos = [BitConverter]::ToUInt16($Record, 0x14)
    while ($pos -lt $Record.Length - 8) {
        $type = [BitConverter]::ToUInt32($Record, $pos)
        $len = [int][BitConverter]::ToUInt32($Record, $pos + 4)
        if ($type -eq [uint32]::MaxValue -or $len -le 0) { return $null }
        if ($type -eq 0x20) {
            if ($Record[$pos + 8] -eq 1) { return , (Read-NtfsRuns -Vol $Vol -Data (Get-NtfsDataRuns -Record $Record -Type 0x20)) }
            $size = [int][BitConverter]::ToUInt32($Record, $pos + 0x10)
            $list = New-Object byte[] $size
            [Array]::Copy($Record, $pos + [BitConverter]::ToUInt16($Record, $pos + 0x14), $list, 0, $size)
            return , $list
        }
        $pos += $len
    }
    return $null
}

# All the runs of a data stream, wherever its pieces are.
function Get-NtfsStream {
    param($Vol, [long]$RecordNumber, [string]$StreamName)
    $rec = Read-MftRecord -Vol $Vol -Number $RecordNumber
    $list = Get-NtfsAttributeList -Vol $Vol -Record $rec
    if ($null -eq $list) {
        $data = Get-NtfsDataRuns -Record $rec -StreamName $StreamName
        if ($data -and $RecordNumber -eq 0 -and -not $StreamName) { $Vol.MftRuns = @($data.Runs) }
        return $data
    }
    $pieces = @()
    $pos = 0
    while ($pos + 0x1A -le $list.Length) {
        $len = [int][BitConverter]::ToUInt16($list, $pos + 4)
        if ($len -lt 0x1A) { break }
        $name = [System.Text.Encoding]::Unicode.GetString($list, $pos + $list[$pos + 7], 2 * $list[$pos + 6])
        if ([BitConverter]::ToUInt32($list, $pos) -eq 0x80 -and $name -eq $StreamName) {
            # The low 48 bits are the record number; the rest counts its reuses.
            $pieces += , @{ Vcn = [BitConverter]::ToInt64($list, $pos + 8); Record = ([BitConverter]::ToInt64($list, $pos + 0x10) -band 0xFFFFFFFFFFFFL) }
        }
        $pos += $len
    }
    $runs = @(); $size = $null
    foreach ($piece in ($pieces | Sort-Object { $_.Vcn })) {
        $from = if ($piece.Record -eq $RecordNumber) { $rec } else { Read-MftRecord -Vol $Vol -Number $piece.Record }
        $data = Get-NtfsDataRuns -Record $from -StreamName $StreamName -StartVcn $piece.Vcn
        if (-not $data) { throw "record $($piece.Record) does not hold the piece at cluster $($piece.Vcn) the attribute list places there" }
        $runs += $data.Runs
        if ($null -eq $size) { $size = $data.RealSize }
        # Each piece of the $MFT is what makes the next one reachable.
        if ($RecordNumber -eq 0 -and -not $StreamName) { $Vol.MftRuns = @($runs) }
    }
    if ($null -eq $size) { return $null }
    return @{ Runs = $runs; RealSize = $size }
}

# The entries of one node of a folder's index, looking for a name. $Header is where the node
# header is: the first entry and the end of the last one are counted from it.
function Find-NtfsIndexEntry {
    param([byte[]]$Node, [int]$Header, [string]$Name)
    $p = $Header + [int][BitConverter]::ToUInt32($Node, $Header)
    $end = [math]::Min($Node.Length, $Header + [int][BitConverter]::ToUInt32($Node, $Header + 4))
    while ($p + 0x10 -le $end) {
        $len = [int][BitConverter]::ToUInt16($Node, $p + 8)
        # The last entry has no name, only this mark.
        if ($len -lt 0x10 -or ($Node[$p + 12] -band 2)) { break }
        if ($len -ge 0x52) {
            $chars = [int]$Node[$p + 0x50]
            if ($p + 0x52 + (2 * $chars) -le $end -and [System.Text.Encoding]::Unicode.GetString($Node, $p + 0x52, 2 * $chars) -eq $Name) {
                return ([BitConverter]::ToInt64($Node, $p) -band 0xFFFFFFFFFFFFL)
            }
        }
        $p += $len
    }
    return $null
}

# The MFT record number of a file in a folder, or $null. Windows does not open the folders of
# the file system itself, such as $Extend, so their index is read here: a small one is inside
# the record, a larger one in blocks of its own.
function Get-NtfsChildRecord {
    param($Vol, [long]$Folder, [string]$Name)
    $rec = Read-MftRecord -Vol $Vol -Number $Folder
    $blockSize = 4096
    $pos = [int][BitConverter]::ToUInt16($rec, 0x14)
    while ($pos -lt $rec.Length - 8) {
        $type = [BitConverter]::ToUInt32($rec, $pos)
        $len = [int][BitConverter]::ToUInt32($rec, $pos + 4)
        if ($type -eq [uint32]::MaxValue -or $len -le 0) { break }
        if ($type -eq 0x90) {
            $value = $pos + [BitConverter]::ToUInt16($rec, $pos + 0x14)
            $blockSize = [int][BitConverter]::ToUInt32($rec, $value + 8)
            $found = Find-NtfsIndexEntry -Node $rec -Header ($value + 0x10) -Name $Name
            if ($null -ne $found) { return $found }
        }
        $pos += $len
    }
    $blocks = Get-NtfsDataRuns -Record $rec -StreamName '$I30' -Type 0xA0
    if (-not $blocks) { return $null }
    $all = Read-NtfsRuns -Vol $Vol -Data $blocks
    for ($at = 0; $at + $blockSize -le $all.Length; $at += $blockSize) {
        if ([System.Text.Encoding]::ASCII.GetString($all, $at, 4) -ne 'INDX') { continue }
        $node = New-Object byte[] $blockSize
        [Array]::Copy($all, $at, $node, 0, $blockSize)
        $found = Find-NtfsIndexEntry -Node (Invoke-NtfsFixup -Record $node) -Header 0x18 -Name $Name
        if ($null -ne $found) { return $found }
    }
    return $null
}

# Write an NTFS metafile (by MFT record number) out to disk, following its data runs.
# -SkipHole leaves out what is no longer there at the beginning. The change journal only grows
# and Windows frees its oldest part, so it says to be many GB and holds a few MB.
function Export-NtfsMetafile {
    param($Vol, [long]$RecordNumber, [string]$StreamName, [string]$Target, [switch]$SkipHole)
    $data = Get-NtfsStream -Vol $Vol -RecordNumber $RecordNumber -StreamName $StreamName
    if (-not $data) { throw "no non-resident data stream '$StreamName' in record $RecordNumber" }

    # Every bound below is [long]: the $MFT runs to several GB, and mixing an Int32
    # literal into [math]::Min() makes PowerShell pick the Int32 overload and overflow.
    $chunkMax = [long]8MB
    $out = [System.IO.File]::Create($Target)
    try {
        $left = [long]$data.RealSize
        $buf = New-Object byte[] $chunkMax
        $begun = -not $SkipHole
        foreach ($run in $data.Runs) {
            if ($left -le 0) { break }
            $runBytes = [long]$run.Clusters * $Vol.ClusterSize
            if (-not $begun -and $run.Lcn -lt 0) { $left -= $runBytes; continue }
            $begun = $true
            if ($run.Lcn -lt 0) {
                # Sparse run: the file occupies the range but no clusters are allocated.
                [Array]::Clear($buf, 0, $buf.Length)
                while ($runBytes -gt 0 -and $left -gt 0) {
                    $take = [int][math]::Min([math]::Min($chunkMax, $runBytes), $left)
                    $out.Write($buf, 0, $take); $runBytes -= $take; $left -= $take
                }
            }
            else {
                # Read sequentially through the run: raw device reads must stay sector
                # aligned, and both the run length and the chunk are cluster multiples.
                $Vol.Stream.Position = [long]$run.Lcn * $Vol.ClusterSize
                while ($runBytes -gt 0 -and $left -gt 0) {
                    $chunk = [int][math]::Min($chunkMax, $runBytes)
                    $got = 0
                    while ($got -lt $chunk) {
                        $n = $Vol.Stream.Read($buf, $got, $chunk - $got)
                        if ($n -le 0) { break }
                        $got += $n
                    }
                    if ($got -lt $chunk) { throw "short read at cluster $($run.Lcn) ($got of $chunk bytes)" }
                    $take = [int][math]::Min([long]$chunk, $left)
                    $out.Write($buf, 0, $take)
                    $runBytes -= $chunk; $left -= $take
                }
            }
        }
    }
    finally { $out.Dispose() }
    # A silently short file must not pass as complete.
    if ($left -gt 0) {
        throw ("incomplete: data runs cover {0} of {1} bytes (some of its pieces are missing)" -f ($data.RealSize - $left), $data.RealSize)
    }
}

function Collect-RawNtfs {
    # Reading from the shadow copy keeps the metafiles consistent with the hives taken
    # from the same snapshot, and nothing moves underneath a multi-GB read.
    param([string]$Letter, [string]$Device)
    $vol = $null; $from = $null; $why = 'no source'
    foreach ($path in @($Device, "\\.\${Letter}:")) {
        if (-not $path) { continue }
        try { $vol = Open-NtfsVolume -Path $path; $from = $path; break }
        catch { $why = $_.Exception.Message }
    }
    if (-not $vol) {
        Write-Manifest -Action 'ntfs_raw' -Command "open raw volume ${Letter}:" -Target $null -Category 'disk' `
            -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'degraded' -Message $why
        Write-Log "  raw NTFS unavailable on ${Letter}: - $why" 'WARN'
        return
    }
    try {
        Write-Log ("  $Letter from {0}: {1}-byte clusters, {2}-byte MFT records" -f $from, $vol.ClusterSize, $vol.RecordSize)
        # N: the record, always the same one. S: the stream in it.
        $files = @(@{ N = 0; F = '$MFT'; S = '' }, @{ N = 2; F = '$LogFile'; S = '' }, @{ N = 7; F = '$Boot'; S = '' }, @{ N = 9; F = '$Secure_$SDS'; S = '$SDS' })
        foreach ($m in $files) {
            $target = Get-CollectionPath "${Letter}:\$($m.F)"
            Invoke-Step -Action 'ntfs_raw' -Category 'disk' -Command ("raw read {0}:\{1} (MFT record {2})" -f $Letter, $m.F, $m.N) `
                -Target $target -Script { Export-NtfsMetafile -Vol $vol -RecordNumber $m.N -StreamName $m.S -Target $target }
        }
        # The change journal is optional, and its record a different one on each volume.
        $journal = $null; $why = 'this volume has no change journal'; $status = 'skipped'
        try { $journal = Get-NtfsChildRecord -Vol $vol -Folder 11 -Name '$UsnJrnl' } catch { $why = $_.Exception.Message; $status = 'error' }
        if ($null -eq $journal) {
            Write-Manifest -Action 'ntfs_raw' -Command ('raw read {0}:\$Extend\$UsnJrnl:$J' -f $Letter) -Target $null -Category 'disk' `
                -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status $status -Message $why
            Write-Log ('  {0}:\$Extend\$UsnJrnl:$J - {1}' -f $Letter, $why) 'WARN'
        }
        else {
            $target = Get-CollectionPath ('{0}:\$Extend\$J' -f $Letter)
            Invoke-Step -Action 'ntfs_raw' -Category 'disk' -Command ('raw read {0}:\$Extend\$UsnJrnl:$J (MFT record {1}), without the freed part' -f $Letter, $journal) `
                -Target $target -Script { Export-NtfsMetafile -Vol $vol -RecordNumber $journal -StreamName '$J' -Target $target -SkipHole }
        }
    }
    finally { if ($vol -and $vol.Stream) { $vol.Stream.Dispose() } }
}

# --- Historical collection from EXISTING shadow copies (-Vss) -----------------------
# Distinct from the snapshot above: that one is created now, purely to defeat file locks.
# These are the restore points already on the volume, and they hold *previous* versions of
# the same artifacts - often the only way to recover what an attacker altered or deleted.

function Get-ExistingShadowCopies {
    try {
        $vol = Get-CimInstance Win32_Volume -Filter "DriveLetter='$env:SystemDrive'" -ErrorAction Stop
        if (-not $vol) { return @() }
        return @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop |
            Where-Object { $_.VolumeName -eq $vol.DeviceID } | Sort-Object InstallDate)
    }
    catch { return @() }
}

function Mount-ShadowDevice {
    param([string]$Device)
    $link = Join-Path $env:TEMP ('aeng_vss_' + [guid]::NewGuid().ToString('N'))
    # New-Item first: pure PowerShell, no child process. mklink is the fallback for hosts
    # where it does not accept a device target. Never let a failure here abort the run.
    try {
        New-Item -ItemType SymbolicLink -Path $link -Target ($Device + '\') -ErrorAction Stop | Out-Null
        if (Test-Path -LiteralPath $link) { return $link }
    }
    catch { }
    try {
        $null = Invoke-Native -Exe 'cmd.exe' -Arguments '/c', 'mklink', '/d', $link, ($Device + '\') -TimeoutSec 60
        if (Test-Path -LiteralPath $link) { return $link }
    }
    catch { }
    return $null
}

function Dismount-ShadowDevice {
    param([string]$Link)
    if (-not $Link) { return }
    # Remove only the link, never follow it into the snapshot.
    try { [System.IO.Directory]::Delete($Link); return } catch { }
    try { if (Test-Path -LiteralPath $Link) { $null = Invoke-Native -Exe 'cmd.exe' -Arguments '/c', 'rmdir', $Link -TimeoutSec 60 } } catch { }
}

function Get-ShadowDirs {
    param([string]$Dir)
    if (-not [System.IO.Directory]::Exists($Dir)) { return @() }
    try { return @([System.IO.Directory]::GetDirectories($Dir)) }
    catch { Write-Unreadable -Path $Dir -Reason $_.Exception.GetBaseException().Message; return @() }
}

# Copy out of a shadow copy into a VSS<N>\ folder (mirrors the volume root, KAPE-style).
function Add-VssFile {
    param([string]$Root, [string]$Prefix, [string]$Rel)
    $src = $Root.TrimEnd('\') + '\' + $Rel
    if (-not (Test-SourceFile $src)) { return }
    $target = Join-Path $outRoot (Join-Path $Prefix $Rel)
    Invoke-Step -Action 'vss_historical' -Category 'disk' -Command "$Prefix copy $Rel" -Target $target `
        -Script { Copy-SourceFile -Source $src -Target $target }
}

function Add-VssTree {
    param([string]$Root, [string]$Prefix, [string]$RelRoot, [string]$Pattern = '*')
    $base = $Root.TrimEnd('\')
    foreach ($s in (Get-TreeFiles -Root ($base + '\' + $RelRoot) -Pattern $Pattern)) {
        $src = $s
        $target = Join-Path $outRoot (Join-Path $Prefix $src.Substring($base.Length + 1))
        Invoke-Step -Action 'vss_historical' -Category 'disk' `
            -Command "$Prefix copy $($src.Substring($base.Length + 1))" -Target $target `
            -Script { Copy-SourceFile -Source $src -Target $target }
    }
}

function Collect-ShadowHistory {
    $shadows = Get-ExistingShadowCopies
    if ($shadows.Count -eq 0) {
        Write-Manifest -Action 'vss_history' -Command 'enumerate Win32_ShadowCopy' -Target $null -Category 'disk' `
            -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'skipped' `
            -Message 'no existing shadow copies on this volume (System Protection may be off)'
        Write-Log '  no existing shadow copies found' 'WARN'
        return
    }
    Write-Log "  $($shadows.Count) existing shadow copy(ies) found - collecting historical artifacts"
    Write-Log "  (this repeats the key artifact set per snapshot; expect the collection to grow accordingly)"
    $i = 0
    foreach ($sc in $shadows) {
        $i++
        $prefix = "VSS$i"
        $link = Mount-ShadowDevice $sc.DeviceObject
        $root = if ($link) { $link } else { $sc.DeviceObject }
        Write-Log ("  {0} <- {1} (created {2})" -f $prefix, $sc.ID, $sc.InstallDate)
        Write-Manifest -Action 'vss_history' -Command "mount $($sc.ID)" -Target $null -Category 'disk' `
            -ExitCode 0 -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'ok' `
            -Message "$prefix = shadow copy $($sc.ID) created $($sc.InstallDate)"
        try {
            $users = @(Get-ShadowDirs ($root.TrimEnd('\') + '\Users') | ForEach-Object { "$env:SystemDrive\Users\" + (Split-Path -Leaf $_) })
            foreach ($e in $script:Catalog) {
                if (-not $e.History) { continue }
                foreach ($path in (Expand-CatalogPath $e.Path $users)) {
                    $rel = $path.Substring(3)
                    if ($e.Kind -in 'hive', 'system_hive') { foreach ($ext in '', '.LOG1', '.LOG2') { Add-VssFile $root $prefix ($rel + $ext) } }
                    elseif ($e.Kind -eq 'file') { Add-VssFile $root $prefix $rel }
                    else { foreach ($f in $(if ($e.Filter) { $e.Filter } else { '*' })) { Add-VssTree $root $prefix $rel $f } }
                }
            }
        }
        finally { Dismount-ShadowDevice $link }
    }
}

# Loaded user hives can be saved with no VSS at all.
function Save-LoadedUserHives {
    Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
        Where-Object { -not $_.Special -and $_.LocalPath -match '^[A-Za-z]:\\' } | ForEach-Object {
            $sid = $_.SID
            $t1 = Get-CollectionPath "$($_.LocalPath)\NTUSER.DAT"
            Invoke-Step -Action 'registry_save' -Category 'disk' -Command "reg save HKU\$sid" -Target $t1 `
                -Script { Invoke-Native -Exe 'reg.exe' -Arguments 'save', "HKU\$sid", $t1, '/y' }
            $t2 = Get-CollectionPath "$($_.LocalPath)\AppData\Local\Microsoft\Windows\UsrClass.dat"
            Invoke-Step -Action 'registry_save' -Category 'disk' -Command "reg save HKU\${sid}_Classes" -Target $t2 `
                -Script { Invoke-Native -Exe 'reg.exe' -Arguments 'save', "HKU\${sid}_Classes", $t2, '/y' }
        }
}

function Save-SystemHives {
    $missing = @('SYSTEM', 'HKLM\SYSTEM'), @('SOFTWARE', 'HKLM\SOFTWARE'), @('SAM', 'HKLM\SAM'), @('SECURITY', 'HKLM\SECURITY'), @('DEFAULT', 'HKU\.DEFAULT') |
        Where-Object { -not (Test-Collected "$env:SystemRoot\System32\config\$($_[0])") }
    if (-not $missing) { return }
    if (-not (Test-BuiltinTool -Exe 'reg.exe' -ProbeArgs @('query', 'HKLM', '/ve') -Purpose 'registry hives cannot be saved')) { return }
    foreach ($h in $missing) {
        $target = Get-CollectionPath "$env:SystemRoot\System32\config\$($h[0])"
        Invoke-Step -Action 'registry_save' -Category 'disk' -Command "reg save $($h[1])" -Target $target `
            -Script { Invoke-Native -Exe 'reg.exe' -Arguments 'save', $h[1], $target, '/y' }
    }
}

# Without a shadow copy the event log service holds every log open. wevtutil exports by
# channel name, which is the file name with '/' written as '%4'; archived logs have no
# channel (15007) but are not locked either, so those are copied.
function Export-EventLogs {
    param([string]$LogDir)
    $usable = Test-BuiltinTool -Exe 'wevtutil.exe' -ProbeArgs @('gl', 'Application') -Purpose 'event logs will be copied instead of exported'
    foreach ($path in (Get-TreeFiles -Root $LogDir -Pattern '*.evtx')) {
        if ($usable) {
            $channel = [System.IO.Path]::GetFileNameWithoutExtension($path) -replace '%4', '/'
            $target = Get-CollectionPath $path
            Invoke-Step -Action 'eventlog_export' -Category 'disk' -BenignExitCodes 15007 -Source $path `
                -Command "wevtutil epl `"$channel`"" -Target $target `
                -Script { Invoke-Native -Exe 'wevtutil.exe' -Arguments 'epl', $channel, $target -TimeoutSec 900 }
        }
        Add-DiskFile -Source $path
    }
}

function Collect-Disk {
    Write-Log "Collecting disk artifacts [profile=$Profile]"
    $profiles = @(Get-UserProfiles)
    $volumes = @(Get-LocalVolumes)

    # Existing shadow copies go first: making a new one can push the oldest out, and those
    # are the ones that hold what was there before the incident.
    if ($Vss) {
        if (-not $script:IsElevated) {
            Write-Manifest -Action 'vss_history' -Command 'n/a' -Target $null -Category 'disk' `
                -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'skipped' `
                -Message 'historical shadow-copy collection requires elevation'
            Write-Log '  -Vss requires elevation - skipped' 'WARN'
        }
        else {
            Write-Log 'Collecting historical artifacts from existing shadow copies...'
            Collect-ShadowHistory
        }
    }

    if (-not $script:IsElevated) {
        Write-Manifest -Action 'vss_snapshot' -Command 'n/a' -Target $null -Category 'disk' `
            -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'skipped' `
            -Message 'locked files (hives, Amcache, SRUM, browser databases) require elevation'
        Write-Manifest -Action 'ntfs_raw' -Command 'n/a' -Target $null -Category 'disk' `
            -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'skipped' `
            -Message 'raw NTFS access ($MFT / $LogFile) requires elevation'
        Write-Log '  locked files and NTFS metafiles skipped - run elevated to acquire them' 'WARN'
        Collect-DiskFiles -Profiles $profiles -Volumes $volumes
        return
    }

    # Only the volumes files are taken from: the system one and any other with profiles.
    $needed = @($script:SystemLetter) + @($profiles | ForEach-Object { $_.Substring(0, 1).ToUpper() } | Where-Object { $_ -in $volumes }) | Select-Object -Unique
    try {
        foreach ($letter in $needed) {
            Write-Log "Creating a shadow copy of ${letter}: to read from..."
            $snap = New-ShadowSnapshot -Letter $letter
            if ($snap) { $script:Snapshots[$letter] = $snap }
            else { Write-Log "  VSS unavailable ($script:VssDiag) - falling back to reg save / wevtutil / esentutl" 'WARN' }
            Write-Manifest -Action 'vss_snapshot' -Command "Win32_ShadowCopy.Create ${letter}:" -Target $null -Category 'disk' `
                -ExitCode $(if ($snap) { 0 }) -Bytes 0 -Sha256 $null -DurationMs 0 -Status $(if ($snap) { 'ok' } else { 'degraded' }) `
                -Message $(if ($snap) { $script:VssDiag } else { "shadow copy unavailable: $script:VssDiag" })
        }
        Collect-DiskFiles -Profiles $profiles -Volumes $volumes
        Write-Log 'Extracting NTFS metafiles ($MFT, $UsnJrnl:$J, $LogFile...) by raw volume read...'
        foreach ($letter in $volumes) {
            $device = if ($script:Snapshots[$letter]) { $script:Snapshots[$letter].Cim.DeviceObject } else { '' }
            Collect-RawNtfs -Letter $letter -Device $device
        }
    }
    finally {
        foreach ($snap in @($script:Snapshots.Values)) { Remove-ShadowSnapshot $snap }
        $script:Snapshots.Clear()
    }
}

# What is collected is this list; everything else in this script is how. Paths name the live
# volume, wherever they end up being read from. '%user%' stands for each profile, '%volume%'
# for each volume.
# >>> artifact catalog (generated by tools/build_catalog.py from artifacts/ - do not edit here)
$script:Catalog = @(
    # win_system_hives: How is the host configured, which services and accounts does it have, what starts on its own?
    @{ Id = 'win_system_hives'; Kind = 'system_hive'; Path = '%system32%\config\SYSTEM'; History = $true }
    @{ Id = 'win_system_hives'; Kind = 'system_hive'; Path = '%system32%\config\SOFTWARE'; History = $true }
    @{ Id = 'win_system_hives'; Kind = 'system_hive'; Path = '%system32%\config\SAM'; History = $true }
    @{ Id = 'win_system_hives'; Kind = 'system_hive'; Path = '%system32%\config\SECURITY'; History = $true }
    @{ Id = 'win_system_hives'; Kind = 'system_hive'; Path = '%system32%\config\DEFAULT'; History = $true }
    # win_user_hives: What did each user run, open and connect to?
    @{ Id = 'win_user_hives'; Kind = 'hive'; Path = '%user%\NTUSER.DAT'; Admin = $true; History = $true }
    @{ Id = 'win_user_hives'; Kind = 'hive'; Path = '%user%\AppData\Local\Microsoft\Windows\UsrClass.dat'; Admin = $true; History = $true }
    # win_amcache: Which programs have been on this host, and with what hash?
    @{ Id = 'win_amcache'; Kind = 'hive'; Path = '%systemroot%\AppCompat\Programs\Amcache.hve'; Admin = $true; History = $true }
    # win_regback: What did the registry look like before?
    @{ Id = 'win_regback'; Kind = 'tree'; Path = '%system32%\config\RegBack' }
    # win_service_hives: What did the accounts of services run and open? A program that broke in through one leaves its traces here.
    @{ Id = 'win_service_hives'; Kind = 'hive'; Path = '%services%\NTUSER.DAT'; Admin = $true; History = $true }
    # win_event_logs: Who logged on, what was installed and what was alerted on? Every channel, not a selection.
    @{ Id = 'win_event_logs'; Kind = 'event_logs'; Path = '%system32%\winevt\Logs'; Filter = '*.evtx'; History = $true }
    # win_defender_log: What did Microsoft Defender scan, block or have excluded?
    @{ Id = 'win_defender_log'; Kind = 'tree'; Path = '%programdata%\Microsoft\Windows Defender\Support'; Filter = 'MPLog-*' }
    # win_defender_detections: What did Microsoft Defender detect, and where?
    @{ Id = 'win_defender_detections'; Kind = 'tree'; Path = '%programdata%\Microsoft\Windows Defender\Scans\History\Service' }
    # win_firewall_log: Which connections did the host firewall allow or drop?
    @{ Id = 'win_firewall_log'; Kind = 'tree'; Path = '%system32%\LogFiles\Firewall' }
    # win_iis_logs: What was requested of the web server, and from where?
    @{ Id = 'win_iis_logs'; Kind = 'tree'; Path = '%systemdrive%\inetpub\logs\LogFiles'; Profiles = 'full', 'web' }
    # win_srum: Which programs used the network, for how much and under which user?
    @{ Id = 'win_srum'; Kind = 'tree'; Path = '%system32%\sru'; Admin = $true; History = $true }
    # win_prefetch: Which programs ran, when and how many times?
    @{ Id = 'win_prefetch'; Kind = 'tree'; Path = '%systemroot%\Prefetch'; Filter = '*.pf' }
    # win_pca: Which programs were started from Explorer? (Windows 11)
    @{ Id = 'win_pca'; Kind = 'file'; Path = '%systemroot%\AppCompat\pca\PcaAppLaunchDic.txt' }
    @{ Id = 'win_pca'; Kind = 'file'; Path = '%systemroot%\AppCompat\pca\PcaGeneralDb0.txt' }
    @{ Id = 'win_pca'; Kind = 'file'; Path = '%systemroot%\AppCompat\pca\PcaGeneralDb1.txt' }
    # win_recentfilecache: Which programs ran recently? (Windows 7)
    @{ Id = 'win_recentfilecache'; Kind = 'file'; Path = '%systemroot%\AppCompat\Programs\RecentFileCache.bcf' }
    # win_powershell_history: What did each user type in PowerShell?
    @{ Id = 'win_powershell_history'; Kind = 'file'; Path = '%user%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt' }
    # win_error_reports: Which programs crashed, and from which path? Outlives the program itself.
    @{ Id = 'win_error_reports'; Kind = 'tree'; Path = '%programdata%\Microsoft\Windows\WER\ReportArchive' }
    @{ Id = 'win_error_reports'; Kind = 'tree'; Path = '%programdata%\Microsoft\Windows\WER\ReportQueue' }
    @{ Id = 'win_error_reports'; Kind = 'tree'; Path = '%user%\AppData\Local\Microsoft\Windows\WER' }
    # win_powershell_other: What was typed in other PowerShell consoles, by service accounts, or left unsaved in its editor?
    @{ Id = 'win_powershell_other'; Kind = 'tree'; Path = '%user%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine'; Filter = '*_history.txt', '*.ps1' }
    @{ Id = 'win_powershell_other'; Kind = 'tree'; Path = '%services%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine'; Filter = '*_history.txt', '*.ps1' }
    @{ Id = 'win_powershell_other'; Kind = 'tree'; Path = '%user%\AppData\Local\Microsoft_Corporation'; Filter = '*_history.txt', '*.ps1' }
    # win_scheduled_tasks: Which tasks are scheduled, and what do they run?
    @{ Id = 'win_scheduled_tasks'; Kind = 'tree'; Path = '%system32%\Tasks' }
    @{ Id = 'win_scheduled_tasks'; Kind = 'tree'; Path = '%systemroot%\SysWOW64\Tasks' }
    # win_at_jobs: Are there tasks in the old format, which current tools do not list?
    @{ Id = 'win_at_jobs'; Kind = 'tree'; Path = '%systemroot%\Tasks'; Filter = '*.job' }
    # win_startup_folders: What starts when a user logs on?
    @{ Id = 'win_startup_folders'; Kind = 'tree'; Path = '%programdata%\Microsoft\Windows\Start Menu\Programs\Startup' }
    @{ Id = 'win_startup_folders'; Kind = 'tree'; Path = '%user%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
    # win_wmi_repository: Is anything persisting through WMI event subscriptions?
    @{ Id = 'win_wmi_repository'; Kind = 'tree'; Path = '%system32%\wbem\Repository'; Admin = $true }
    # win_powershell_profiles: Does something run whenever PowerShell starts?
    @{ Id = 'win_powershell_profiles'; Kind = 'file'; Path = '%system32%\WindowsPowerShell\v1.0\profile.ps1' }
    @{ Id = 'win_powershell_profiles'; Kind = 'file'; Path = '%system32%\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1' }
    @{ Id = 'win_powershell_profiles'; Kind = 'file'; Path = '%user%\Documents\WindowsPowerShell\profile.ps1' }
    @{ Id = 'win_powershell_profiles'; Kind = 'file'; Path = '%user%\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1' }
    @{ Id = 'win_powershell_profiles'; Kind = 'file'; Path = '%user%\Documents\PowerShell\profile.ps1' }
    @{ Id = 'win_powershell_profiles'; Kind = 'file'; Path = '%user%\Documents\PowerShell\Microsoft.PowerShell_profile.ps1' }
    # win_powershell_jobs: Which jobs did PowerShell schedule, and what did they return?
    @{ Id = 'win_powershell_jobs'; Kind = 'tree'; Path = '%user%\AppData\Local\Microsoft\Windows\PowerShell\ScheduledJobs' }
    @{ Id = 'win_powershell_jobs'; Kind = 'tree'; Path = '%services%\AppData\Local\Microsoft\Windows\PowerShell\ScheduledJobs' }
    # win_at_log: When did the tasks in the old format run?
    @{ Id = 'win_at_log'; Kind = 'file'; Path = '%systemroot%\SchedLgU.txt' }
    @{ Id = 'win_at_log'; Kind = 'file'; Path = '%systemroot%\Tasks\SchedLgU.txt' }
    # win_group_policy: Which policies and scripts of start, stop and logon does this host apply?
    @{ Id = 'win_group_policy'; Kind = 'tree'; Path = '%system32%\GroupPolicy' }
    @{ Id = 'win_group_policy'; Kind = 'tree'; Path = '%system32%\GroupPolicyUsers' }
    # win_sysvol: Which policies, tasks and scripts does this domain controller give to the whole domain?
    @{ Id = 'win_sysvol'; Kind = 'tree'; Path = '%systemroot%\SYSVOL\domain'; Filter = '*.xml', '*.ini', '*.inf', '*.pol', '*.bat', '*.cmd', '*.ps1', '*.vbs', '*.js'; Profiles = 'full', 'dc' }
    # win_recent_files: Which files and folders did each user open?
    @{ Id = 'win_recent_files'; Kind = 'tree'; Path = '%user%\AppData\Roaming\Microsoft\Windows\Recent' }
    # win_chromium_history: Which sites did each user visit, and what did they download? Every browser profile, not just the default.
    @{ Id = 'win_chromium_history'; Kind = 'tree'; Path = '%user%\AppData\Local\Google\Chrome\User Data'; Filter = 'History', 'History-journal', 'History-wal', 'History-shm'; Admin = $true }
    @{ Id = 'win_chromium_history'; Kind = 'tree'; Path = '%user%\AppData\Local\Microsoft\Edge\User Data'; Filter = 'History', 'History-journal', 'History-wal', 'History-shm'; Admin = $true }
    # win_firefox_history: The same, in Firefox.
    @{ Id = 'win_firefox_history'; Kind = 'tree'; Path = '%user%\AppData\Roaming\Mozilla\Firefox\Profiles'; Filter = 'places.sqlite', 'places.sqlite-wal', 'places.sqlite-shm'; Admin = $true }
    # win_webcache: What was requested through the components of Internet Explorer and Windows itself?
    @{ Id = 'win_webcache'; Kind = 'tree'; Path = '%user%\AppData\Local\Microsoft\Windows\WebCache'; Admin = $true }
    # win_activity_timeline: Which applications and documents did each user have open, and when?
    @{ Id = 'win_activity_timeline'; Kind = 'tree'; Path = '%user%\AppData\Local\ConnectedDevicesPlatform'; Filter = 'ActivitiesCache.db', 'ActivitiesCache.db-wal', 'ActivitiesCache.db-shm'; Admin = $true }
    # win_recycle_bin: What was deleted, from where and when? The deleted content itself ($R) is not taken.
    @{ Id = 'win_recycle_bin'; Kind = 'tree'; Path = '%volume%\$Recycle.Bin'; Filter = '$I*' }
    # win_search_index: Which files existed that no longer do?
    @{ Id = 'win_search_index'; Kind = 'tree'; Path = '%programdata%\Microsoft\Search\Data\Applications\Windows'; Filter = 'Windows.edb', 'Windows*.db', 'Windows*.db-wal', 'Windows*.db-shm', '*.jtx', 'edb*.log', '*.jrs', 'edb.chk'; Profiles = 'full', 'ransomware'; Admin = $true }
    # win_shortcuts: Which documents were opened from Office, and what do the shortcuts on the desktop start?
    @{ Id = 'win_shortcuts'; Kind = 'tree'; Path = '%user%\AppData\Roaming\Microsoft\Office\Recent'; Filter = '*.lnk', '*.url', 'index.dat' }
    @{ Id = 'win_shortcuts'; Kind = 'tree'; Path = '%user%\AppData\Roaming\Microsoft\Internet Explorer\Quick Launch'; Filter = '*.lnk', '*.url', 'index.dat' }
    @{ Id = 'win_shortcuts'; Kind = 'tree'; Path = '%user%\Desktop'; Filter = '*.lnk', '*.url', 'index.dat' }
    # win_notepad: What is in the tabs of Notepad, saved or not? (Windows 11)
    @{ Id = 'win_notepad'; Kind = 'tree'; Path = '%user%\AppData\Local\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState'; Filter = '*.bin' }
    # win_other_chromium_history: The same as in Chrome, in the other browsers made from it.
    @{ Id = 'win_other_chromium_history'; Kind = 'tree'; Path = '%user%\AppData\Local\BraveSoftware\Brave-Browser\User Data'; Filter = 'History', 'History-journal', 'History-wal', 'History-shm'; Admin = $true }
    @{ Id = 'win_other_chromium_history'; Kind = 'tree'; Path = '%user%\AppData\Local\Vivaldi\User Data'; Filter = 'History', 'History-journal', 'History-wal', 'History-shm'; Admin = $true }
    @{ Id = 'win_other_chromium_history'; Kind = 'tree'; Path = '%user%\AppData\Local\Chromium\User Data'; Filter = 'History', 'History-journal', 'History-wal', 'History-shm'; Admin = $true }
    @{ Id = 'win_other_chromium_history'; Kind = 'tree'; Path = '%user%\AppData\Roaming\Opera Software'; Filter = 'History', 'History-journal', 'History-wal', 'History-shm'; Admin = $true }
    # win_bits: What was downloaded in the background?
    @{ Id = 'win_bits'; Kind = 'tree'; Path = '%programdata%\Microsoft\Network\Downloader'; Admin = $true }
    # win_hosts: Has name resolution been altered?
    @{ Id = 'win_hosts'; Kind = 'file'; Path = '%system32%\drivers\etc\hosts' }
    # win_rdp_cache: What was on the screen of the hosts reached from here by RDP?
    @{ Id = 'win_rdp_cache'; Kind = 'tree'; Path = '%user%\AppData\Local\Microsoft\Terminal Server Client\Cache' }
    # win_setupapi: Which devices were connected for the first time, and when?
    @{ Id = 'win_setupapi'; Kind = 'tree'; Path = '%systemroot%\INF'; Filter = 'setupapi*.log' }
    # win_user_access_logging: Which users and addresses used each role of this server?
    @{ Id = 'win_user_access_logging'; Kind = 'tree'; Path = '%system32%\LogFiles\Sum' }
    # win_anydesk: Who connected with AnyDesk, from which address, and which files were moved?
    @{ Id = 'win_anydesk'; Kind = 'tree'; Path = '%programdata%\AnyDesk'; Filter = '*.trace*', '*.conf', '*.txt' }
    @{ Id = 'win_anydesk'; Kind = 'tree'; Path = '%user%\AppData\Roaming\AnyDesk'; Filter = '*.trace*', '*.conf', '*.txt' }
    @{ Id = 'win_anydesk'; Kind = 'tree'; Path = '%services%\AppData\Roaming\AnyDesk'; Filter = '*.trace*', '*.conf', '*.txt' }
    # win_teamviewer: The same, with TeamViewer.
    @{ Id = 'win_teamviewer'; Kind = 'tree'; Path = '%programfiles%\TeamViewer'; Filter = 'Connections*.txt', 'TeamViewer*_Logfile*', '*.tvc', 'tvchatfilecache.db*' }
    @{ Id = 'win_teamviewer'; Kind = 'tree'; Path = '%user%\AppData\Roaming\TeamViewer'; Filter = 'Connections*.txt', 'TeamViewer*_Logfile*', '*.tvc', 'tvchatfilecache.db*' }
    @{ Id = 'win_teamviewer'; Kind = 'tree'; Path = '%user%\AppData\Local\TeamViewer\Database'; Filter = 'Connections*.txt', 'TeamViewer*_Logfile*', '*.tvc', 'tvchatfilecache.db*' }
    # win_screenconnect: The same, with ScreenConnect. Which server does its client obey, and is a server of it running here?
    @{ Id = 'win_screenconnect'; Kind = 'tree'; Path = '%programdata%\ScreenConnect Client*'; Filter = '*.config', 'Session.db*', 'User.xml', '*.aspx', '*.ashx' }
    @{ Id = 'win_screenconnect'; Kind = 'tree'; Path = '%programfiles%\ScreenConnect Client*'; Filter = '*.config', 'Session.db*', 'User.xml', '*.aspx', '*.ashx' }
    @{ Id = 'win_screenconnect'; Kind = 'tree'; Path = '%programfiles%\ScreenConnect\App_Data'; Filter = '*.config', 'Session.db*', 'User.xml', '*.aspx', '*.ashx' }
    @{ Id = 'win_screenconnect'; Kind = 'tree'; Path = '%programfiles%\ScreenConnect\App_Extensions'; Filter = '*.config', 'Session.db*', 'User.xml', '*.aspx', '*.ashx' }
    # win_rustdesk: The same, with RustDesk.
    @{ Id = 'win_rustdesk'; Kind = 'tree'; Path = '%user%\AppData\Roaming\RustDesk'; Filter = '*.toml', '*.log' }
    @{ Id = 'win_rustdesk'; Kind = 'tree'; Path = '%services%\AppData\Roaming\RustDesk'; Filter = '*.toml', '*.log' }
    # win_splashtop: The same, with Splashtop.
    @{ Id = 'win_splashtop'; Kind = 'tree'; Path = '%programfiles%\Splashtop\Splashtop Remote\Server\log'; Filter = '*.log*', '*.txt', '*.sqlite3' }
    @{ Id = 'win_splashtop'; Kind = 'tree'; Path = '%programfiles%\Splashtop\Splashtop Remote\Server\db'; Filter = '*.log*', '*.txt', '*.sqlite3' }
    @{ Id = 'win_splashtop'; Kind = 'tree'; Path = '%programdata%\Splashtop'; Filter = '*.log*', '*.txt', '*.sqlite3' }
    # win_agents: Which other management agents are there, whom do they obey, and what were they told to run?
    @{ Id = 'win_agents'; Kind = 'tree'; Path = '%programfiles%\ATERA Networks\AteraAgent'; Filter = '*.log*', '*.txt', '*.ini', '*.cfg', '*.config', '*.msh', '*.ps1', '*.bat', '*.cmd' }
    @{ Id = 'win_agents'; Kind = 'tree'; Path = '%programfiles%\Mesh Agent'; Filter = '*.log*', '*.txt', '*.ini', '*.cfg', '*.config', '*.msh', '*.ps1', '*.bat', '*.cmd' }
    @{ Id = 'win_agents'; Kind = 'tree'; Path = '%programfiles%\TacticalAgent'; Filter = '*.log*', '*.txt', '*.ini', '*.cfg', '*.config', '*.msh', '*.ps1', '*.bat', '*.cmd' }
    @{ Id = 'win_agents'; Kind = 'tree'; Path = '%programfiles%\Level'; Filter = '*.log*', '*.txt', '*.ini', '*.cfg', '*.config', '*.msh', '*.ps1', '*.bat', '*.cmd' }
    @{ Id = 'win_agents'; Kind = 'tree'; Path = '%programdata%\NinjaRMMAgent\logs'; Filter = '*.log*', '*.txt', '*.ini', '*.cfg', '*.config', '*.msh', '*.ps1', '*.bat', '*.cmd' }
    @{ Id = 'win_agents'; Kind = 'tree'; Path = '%programdata%\Kaseya\Log'; Filter = '*.log*', '*.txt', '*.ini', '*.cfg', '*.config', '*.msh', '*.ps1', '*.bat', '*.cmd' }
    @{ Id = 'win_agents'; Kind = 'tree'; Path = '%programdata%\JWrapper-Remote Access\logs'; Filter = '*.log*', '*.txt', '*.ini', '*.cfg', '*.config', '*.msh', '*.ps1', '*.bat', '*.cmd' }
    @{ Id = 'win_agents'; Kind = 'tree'; Path = '%systemroot%\Action1'; Filter = '*.log*', '*.txt', '*.ini', '*.cfg', '*.config', '*.msh', '*.ps1', '*.bat', '*.cmd' }
    # win_remote_desktops: Who connected with the less common ones?
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%programdata%\Ammyy'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%programdata%\DWAgent*'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%programdata%\LogMeIn\Logs'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%programdata%\Remote Utilities'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%programfiles%\Remote Utilities - Host\Logs'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%programdata%\SupremoRemoteDesktop\Log'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%programdata%\ZohoMeeting'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%user%\AppData\Local\ZohoMeeting'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%system32%\rserver30'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%systemroot%\SysWOW64\rserver30'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%programdata%\RealVNC-Service'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%user%\AppData\Local\RealVNC'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%programdata%\TightVNC\Server\Logs'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    @{ Id = 'win_remote_desktops'; Kind = 'tree'; Path = '%programfiles%\uvnc bvba\UltraVNC'; Filter = '*.log*', '*.html', '*.htm', '*.conf' }
    # win_openssh: Who can come in over SSH, and where was SSH used to go from here?
    @{ Id = 'win_openssh'; Kind = 'file'; Path = '%programdata%\ssh\sshd_config' }
    @{ Id = 'win_openssh'; Kind = 'file'; Path = '%programdata%\ssh\administrators_authorized_keys' }
    @{ Id = 'win_openssh'; Kind = 'tree'; Path = '%programdata%\ssh\logs' }
    @{ Id = 'win_openssh'; Kind = 'file'; Path = '%user%\.ssh\authorized_keys' }
    @{ Id = 'win_openssh'; Kind = 'file'; Path = '%user%\.ssh\known_hosts' }
    @{ Id = 'win_openssh'; Kind = 'file'; Path = '%user%\.ssh\known_hosts.old' }
    @{ Id = 'win_openssh'; Kind = 'file'; Path = '%user%\.ssh\config' }
    # win_tunnels: Is there a tunnel that lets somebody in, or traffic out, past the firewall?
    @{ Id = 'win_tunnels'; Kind = 'tree'; Path = '%user%\AppData\Local\ngrok'; Filter = '*.yml', '*.yaml', '*.json', '*.log*', '*.txt', '*.conf', '*.ovpn' }
    @{ Id = 'win_tunnels'; Kind = 'tree'; Path = '%user%\.ngrok2'; Filter = '*.yml', '*.yaml', '*.json', '*.log*', '*.txt', '*.conf', '*.ovpn' }
    @{ Id = 'win_tunnels'; Kind = 'tree'; Path = '%services%\AppData\Local\ngrok'; Filter = '*.yml', '*.yaml', '*.json', '*.log*', '*.txt', '*.conf', '*.ovpn' }
    @{ Id = 'win_tunnels'; Kind = 'tree'; Path = '%user%\.cloudflared'; Filter = '*.yml', '*.yaml', '*.json', '*.log*', '*.txt', '*.conf', '*.ovpn' }
    @{ Id = 'win_tunnels'; Kind = 'tree'; Path = '%services%\.cloudflared'; Filter = '*.yml', '*.yaml', '*.json', '*.log*', '*.txt', '*.conf', '*.ovpn' }
    @{ Id = 'win_tunnels'; Kind = 'tree'; Path = '%user%\.vscode\cli'; Filter = '*.yml', '*.yaml', '*.json', '*.log*', '*.txt', '*.conf', '*.ovpn' }
    @{ Id = 'win_tunnels'; Kind = 'tree'; Path = '%programdata%\Tailscale'; Filter = '*.yml', '*.yaml', '*.json', '*.log*', '*.txt', '*.conf', '*.ovpn' }
    @{ Id = 'win_tunnels'; Kind = 'tree'; Path = '%user%\AppData\Local\Tailscale'; Filter = '*.yml', '*.yaml', '*.json', '*.log*', '*.txt', '*.conf', '*.ovpn' }
    @{ Id = 'win_tunnels'; Kind = 'tree'; Path = '%programdata%\Netbird'; Filter = '*.yml', '*.yaml', '*.json', '*.log*', '*.txt', '*.conf', '*.ovpn' }
    @{ Id = 'win_tunnels'; Kind = 'tree'; Path = '%programdata%\ZeroTier\One'; Filter = '*.yml', '*.yaml', '*.json', '*.log*', '*.txt', '*.conf', '*.ovpn' }
    @{ Id = 'win_tunnels'; Kind = 'tree'; Path = '%user%\OpenVPN'; Filter = '*.yml', '*.yaml', '*.json', '*.log*', '*.txt', '*.conf', '*.ovpn' }
    # win_rclone: Where was data copied to with rclone? Its file has the destinations.
    @{ Id = 'win_rclone'; Kind = 'file'; Path = '%user%\.config\rclone\rclone.conf' }
    @{ Id = 'win_rclone'; Kind = 'file'; Path = '%user%\AppData\Roaming\rclone\rclone.conf' }
    @{ Id = 'win_rclone'; Kind = 'file'; Path = '%user%\AppData\Local\rclone\rclone.conf' }
    @{ Id = 'win_rclone'; Kind = 'file'; Path = '%user%\.rclone.conf' }
    @{ Id = 'win_rclone'; Kind = 'file'; Path = '%services%\.config\rclone\rclone.conf' }
    @{ Id = 'win_rclone'; Kind = 'file'; Path = '%services%\AppData\Roaming\rclone\rclone.conf' }
    @{ Id = 'win_rclone'; Kind = 'file'; Path = '%services%\AppData\Local\rclone\rclone.conf' }
    @{ Id = 'win_rclone'; Kind = 'file'; Path = '%services%\.rclone.conf' }
    # win_file_transfer: What was sent with MEGA, FileZilla and other copying programs, and to which servers?
    @{ Id = 'win_file_transfer'; Kind = 'tree'; Path = '%user%\AppData\Local\Mega Limited\MEGAsync'; Filter = '*.log*', '*.xml', '*.sqlite3*', '*.db', '*.db-wal', '*.cfg', '*.duck', '*.html' }
    @{ Id = 'win_file_transfer'; Kind = 'tree'; Path = '%user%\AppData\Roaming\FileZilla'; Filter = '*.log*', '*.xml', '*.sqlite3*', '*.db', '*.db-wal', '*.cfg', '*.duck', '*.html' }
    @{ Id = 'win_file_transfer'; Kind = 'tree'; Path = '%programfiles%\FileZilla Server\Logs'; Filter = '*.log*', '*.xml', '*.sqlite3*', '*.db', '*.db-wal', '*.cfg', '*.duck', '*.html' }
    @{ Id = 'win_file_transfer'; Kind = 'tree'; Path = '%programdata%\filezilla-server'; Filter = '*.log*', '*.xml', '*.sqlite3*', '*.db', '*.db-wal', '*.cfg', '*.duck', '*.html' }
    @{ Id = 'win_file_transfer'; Kind = 'tree'; Path = '%user%\AppData\Roaming\Cyberduck'; Filter = '*.log*', '*.xml', '*.sqlite3*', '*.db', '*.db-wal', '*.cfg', '*.duck', '*.html' }
    @{ Id = 'win_file_transfer'; Kind = 'tree'; Path = '%user%\AppData\Roaming\FreeFileSync\Logs'; Filter = '*.log*', '*.xml', '*.sqlite3*', '*.db', '*.db-wal', '*.cfg', '*.duck', '*.html' }
    @{ Id = 'win_file_transfer'; Kind = 'tree'; Path = '%user%\AppData\Local\Syncthing'; Filter = '*.log*', '*.xml', '*.sqlite3*', '*.db', '*.db-wal', '*.cfg', '*.duck', '*.html' }
    # win_saved_connections: Which servers do WinSCP, MobaXterm and Remote Desktop have saved?
    @{ Id = 'win_saved_connections'; Kind = 'file'; Path = '%user%\AppData\Roaming\WinSCP.ini' }
    @{ Id = 'win_saved_connections'; Kind = 'file'; Path = '%programfiles%\WinSCP\WinSCP.ini' }
    @{ Id = 'win_saved_connections'; Kind = 'file'; Path = '%user%\AppData\Roaming\MobaXterm\MobaXterm.ini' }
    @{ Id = 'win_saved_connections'; Kind = 'file'; Path = '%user%\Documents\MobaXterm\MobaXterm.ini' }
    @{ Id = 'win_saved_connections'; Kind = 'file'; Path = '%user%\Documents\Default.rdp' }
)
# <<< artifact catalog

function Test-InProfile {
    param($Entry)
    return (-not $Entry.Profiles) -or ($Entry.Profiles -contains $Profile)
}

# The real paths behind the one in an entry.
function Expand-CatalogPath {
    param([string]$Path, [string[]]$Profiles = @(), [string[]]$Volumes = @())
    if ($Path.StartsWith('%user%')) { foreach ($u in $Profiles) { $u + $Path.Substring(6) }; return }
    # Services and remote support tools often run as one of these, which have a profile too.
    if ($Path.StartsWith('%services%')) {
        foreach ($p in 'System32\config\systemprofile', 'SysWOW64\config\systemprofile', 'ServiceProfiles\LocalService', 'ServiceProfiles\NetworkService') {
            "$env:SystemRoot\$p" + $Path.Substring(10)
        }
        return
    }
    $found = if ($Path.StartsWith('%programfiles%')) { foreach ($p in 'Program Files', 'Program Files (x86)') { "$env:SystemDrive\$p" + $Path.Substring(14) } }
    elseif ($Path.EndsWith('*')) { $Path.Replace('%programdata%', $env:ProgramData) }
    if ($found) {
        foreach ($p in $found) {
            if (-not $p.EndsWith('*')) { $p; continue }
            # Only the last folder has a wildcard. The names are looked up where they will be read from.
            $parent = $p.Substring(0, $p.LastIndexOf('\'))
            $real = Resolve-Source $parent
            if (-not [System.IO.Directory]::Exists($real)) { continue }
            foreach ($d in [System.IO.Directory]::GetDirectories($real, $p.Substring($parent.Length + 1))) { $parent + '\' + [System.IO.Path]::GetFileName($d) }
        }
        return
    }
    if ($Path.StartsWith('%volume%')) { foreach ($v in $Volumes) { "${v}:" + $Path.Substring(8) }; return }
    $Path.Replace('%system32%', "$env:SystemRoot\System32").Replace('%systemroot%', $env:SystemRoot).
        Replace('%systemdrive%', $env:SystemDrive).Replace('%programdata%', $env:ProgramData)
}

function Collect-DiskFiles {
    param([string[]]$Profiles, [string[]]$Volumes)
    $snapshot = $script:Snapshots.ContainsKey($script:SystemLetter)

    # Registry hives. reg.exe writes a new, compacted hive without the deleted cells, so it
    # is what is used when there is no snapshot, or when a hive could not be read from it.
    if ($snapshot) { foreach ($e in $script:Catalog) { if ($e.Kind -eq 'system_hive') { Add-Hive (Expand-CatalogPath $e.Path) } } }
    Save-SystemHives
    if ($script:IsElevated -and -not $snapshot) { Save-LoadedUserHives }

    foreach ($e in $script:Catalog) {
        if ($e.Kind -eq 'system_hive' -or -not (Test-InProfile $e) -or ($e.Admin -and -not $script:IsElevated)) { continue }
        $filter = if ($e.Filter) { $e.Filter } else { '*' }
        foreach ($path in (Expand-CatalogPath $e.Path $Profiles $Volumes)) {
            if ($e.Kind -eq 'hive') { Add-Hive $path }
            elseif ($e.Kind -eq 'file') { Add-DiskFile -Source $path }
            elseif ($e.Kind -eq 'event_logs' -and -not $snapshot) { Export-EventLogs -LogDir $path }
            else { Add-DiskTree -Root $path -Filter $filter }
        }
    }
}

# Who runs each program, and which file it is. Each file is read once, however many processes
# it has. Checking a signature can take a third of a second, so there is a limit for all of them
# together, and those outside the Windows folder go first.
function Get-ProcessDetails {
    param([int]$SignatureSeconds = 30)
    # The owner by WMI is one slow call per process. This needs elevation; without it, they
    # would nearly all be unknown anyway.
    $owner = @{}
    try { foreach ($p in (Get-Process -IncludeUserName -ErrorAction Stop)) { $owner[[int]$p.Id] = $p.UserName } } catch { }
    $running = @(Get-CimInstance Win32_Process)
    $files = @{}
    $paths = @($running | ForEach-Object { [string]$_.ExecutablePath } | Where-Object { $_ } | Select-Object -Unique)
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    foreach ($path in ($paths | Sort-Object { $_.StartsWith("$env:SystemRoot\", [StringComparison]::OrdinalIgnoreCase) })) {
        $f = @{ Sha256 = ''; Signature = ''; Signer = ''; Created = ''; Modified = ''; Size = ''; Note = '' }
        $files[$path] = $f
        try {
            $i = New-Object System.IO.FileInfo($path)
            if (-not $i.Exists) { throw 'the file is no longer there' }
            $f.Size = $i.Length; $f.Created = $i.CreationTimeUtc.ToString('o'); $f.Modified = $i.LastWriteTimeUtc.ToString('o')
            if ($clock.Elapsed.TotalSeconds -lt $SignatureSeconds) {
                $s = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
                $f.Signature = [string]$s.Status
                if ($s.SignerCertificate) { $f.Signer = $s.SignerCertificate.Subject }
            }
            else { $f.Note = "signature not checked: over the limit of $SignatureSeconds s" }
        }
        catch { $f.Note = $_.Exception.GetBaseException().Message }
    }
    foreach ($path in $paths) {
        if ($files[$path].Size -eq '') { continue }
        try { $files[$path].Sha256 = Get-FileDigest $path } catch { $files[$path].Note = $_.Exception.GetBaseException().Message }
    }
    foreach ($p in $running) {
        $path = [string]$p.ExecutablePath
        $f = if ($path) { $files[$path] } else { @{} }
        [pscustomobject]@{ ProcessId = $p.ProcessId; Name = $p.Name; User = $owner[[int]$p.ProcessId]; ExecutablePath = $path; Sha256 = $f.Sha256
            SignatureStatus = $f.Signature; Signer = $f.Signer; FileSize = $f.Size; FileCreatedUtc = $f.Created; FileModifiedUtc = $f.Modified; Note = $f.Note }
    }
}

# What WMI runs on its own when something happens, one JSON object per line.
function Get-WmiSubscriptions {
    foreach ($ns in 'root\subscription', 'root\default') {
        foreach ($class in '__EventFilter', '__EventConsumer', '__FilterToConsumerBinding') {
            $row = [ordered]@{ Namespace = $ns; Query = $class }
            try { $found = @(Get-CimInstance -Namespace $ns -ClassName $class -ErrorAction Stop) }
            catch { $row.Error = $_.Exception.Message; ConvertTo-Json $row -Compress; continue }
            $row.Count = $found.Count; ConvertTo-Json $row -Compress
            foreach ($i in $found) {
                $row = [ordered]@{ Namespace = $ns; Class = $i.CimClass.CimClassName }
                foreach ($p in $i.CimInstanceProperties) {
                    if ($null -eq $p.Value) { continue }
                    $row[$p.Name] = if ($p.Name -eq 'CreatorSID') { (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$p.Value, 0)).Value }
                    elseif ($p.Value -is [Microsoft.Management.Infrastructure.CimInstance]) { [string]$p.Value } else { $p.Value }
                }
                ConvertTo-Json $row -Compress
            }
        }
    }
}

function Collect-Volatile {
    Write-Log 'Collecting volatile artifacts (live captures)'
    $v = Join-Path $outRoot 'volatile'

    Invoke-Step -Action 'timezone' -Category 'volatile' -Command 'Get-TimeZone; w32tm /query' `
        -Target (Join-Path $v 'timezone.txt') `
        -Script {
            $o = Join-Path $v 'timezone.txt'
            Get-TimeZone | Format-List | Out-File -FilePath $o -Encoding UTF8
            "`nUTC offset: $utcOffset`nLocal: $(Get-Date -Format o)`nUTC:   $((Get-Date).ToUniversalTime().ToString('o'))" |
                Out-File -FilePath $o -Append -Encoding UTF8
        }

    Invoke-Step -Action 'processes' -Category 'volatile' -Command 'Get-CimInstance Win32_Process' `
        -Target (Join-Path $v 'processes.csv') `
        -Script {
            Get-CimInstance Win32_Process |
                Select-Object ProcessId, ParentProcessId, Name, CommandLine, ExecutablePath, CreationDate, SessionId |
                Export-Csv -Path (Join-Path $v 'processes.csv') -NoTypeInformation -Encoding UTF8
        }

    Invoke-Step -Action 'network' -Category 'volatile' -Command 'Get-NetTCPConnection' `
        -Target (Join-Path $v 'net_connections.csv') `
        -Script {
            Get-NetTCPConnection -ErrorAction SilentlyContinue |
                Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, CreationTime |
                Export-Csv -Path (Join-Path $v 'net_connections.csv') -NoTypeInformation -Encoding UTF8
        }

    Invoke-Step -Action 'network_udp' -Category 'volatile' -Command 'Get-NetUDPEndpoint' `
        -Target (Join-Path $v 'net_udp.csv') `
        -Script {
            Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
                Select-Object LocalAddress, LocalPort, OwningProcess, CreationTime |
                Export-Csv -Path (Join-Path $v 'net_udp.csv') -NoTypeInformation -Encoding UTF8
        }
    # Many implants talk to each other through one with a known name.
    Invoke-Step -Action 'named_pipes' -Category 'volatile' -Command 'list \\.\pipe\' `
        -Target (Join-Path $v 'named_pipes.txt') `
        -Script { [System.IO.File]::WriteAllLines((Join-Path $v 'named_pipes.txt'), [string[]]@([System.IO.Directory]::GetFiles('\\.\pipe\') | Sort-Object)) }

    Invoke-Step -Action 'arp' -Category 'volatile' -Command 'arp -a' `
        -Target (Join-Path $v 'arp.txt') `
        -Script { Save-NativeOutput -Path (Join-Path $v 'arp.txt') -Exe 'arp.exe' -Arguments '-a' -IgnoreExitCode }
    Invoke-Step -Action 'dns_cache' -Category 'volatile' -Command 'Get-DnsClientCache' `
        -Target (Join-Path $v 'dns_cache.csv') `
        -Script { Get-DnsClientCache -ErrorAction SilentlyContinue | Export-Csv -Path (Join-Path $v 'dns_cache.csv') -NoTypeInformation -Encoding UTF8 }

    # Apart from the list of processes, which should not wait for this.
    Invoke-Step -Action 'process_details' -Category 'volatile' -Command 'owner, SHA-256 and signature of each running program' `
        -Target (Join-Path $v 'process_details.csv') `
        -Script { Get-ProcessDetails | Export-Csv -Path (Join-Path $v 'process_details.csv') -NoTypeInformation -Encoding UTF8 }

    Invoke-Step -Action 'wmi_subscriptions' -Category 'volatile' -Command 'Get-CimInstance __EventFilter, __EventConsumer, __FilterToConsumerBinding' `
        -Target (Join-Path $v 'wmi_subscriptions.ndjson') `
        -Script { [System.IO.File]::WriteAllLines((Join-Path $v 'wmi_subscriptions.ndjson'), [string[]]@(Get-WmiSubscriptions)) }

    Invoke-Step -Action 'services' -Category 'volatile' -Command 'Get-CimInstance Win32_Service' `
        -Target (Join-Path $v 'services.csv') `
        -Script {
            Get-CimInstance Win32_Service |
                Select-Object Name, DisplayName, State, StartMode, PathName, StartName |
                Export-Csv -Path (Join-Path $v 'services.csv') -NoTypeInformation -Encoding UTF8
        }

    Invoke-Step -Action 'scheduled_tasks' -Category 'volatile' -Command 'schtasks /query /fo CSV /v' `
        -Target (Join-Path $v 'scheduled_tasks.csv') `
        -Script { Save-NativeOutput -Path (Join-Path $v 'scheduled_tasks.csv') -Exe 'schtasks.exe' -Arguments '/query', '/fo', 'CSV', '/v' }

    Invoke-Step -Action 'local_users' -Category 'volatile' -Command 'Get-CimInstance Win32_UserAccount' `
        -Target (Join-Path $v 'local_users.csv') `
        -Script {
            Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" |
                Select-Object Name, SID, Disabled, Lockout, PasswordRequired |
                Export-Csv -Path (Join-Path $v 'local_users.csv') -NoTypeInformation -Encoding UTF8
        }

    Invoke-Step -Action 'sessions' -Category 'volatile' -Command 'query user' `
        -Target (Join-Path $v 'sessions.txt') `
        -Script {
            # No interactive session is a normal state, reported with a non-zero exit.
            Save-NativeOutput -Path (Join-Path $v 'sessions.txt') -Exe 'query.exe' -Arguments 'user' -IgnoreExitCode
        }

    # Autoruns-style registry triage (fast; complements the offline hives)
    Invoke-Step -Action 'autoruns_registry' -Category 'volatile' -Command 'reg query Run/RunOnce/Winlogon/IFEO' `
        -Target (Join-Path $v 'autoruns_registry.txt') `
        -Script {
            # A key that does not exist is a finding, not an error.
            $o = Join-Path $v 'autoruns_registry.txt'
            $keys = @(
                'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                'HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
                'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
                'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')
            # Every logged-on user, not the one running this.
            foreach ($sid in ([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -match '^S-1-(5-21|12-1)-[\d-]+$' })) {
                foreach ($k in 'Run', 'RunOnce') { $keys += "HKU\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\$k" }
            }
            Set-Content -Path $o -Value '' -Encoding UTF8
            foreach ($k in $keys) {
                Add-Content -Path $o -Value "==== $k ====" -Encoding UTF8
                Save-NativeOutput -Path $o -Exe 'reg.exe' -Arguments 'query', $k, '/s' -Append -IgnoreExitCode
            }
        }

    Invoke-Step -Action 'network_config' -Category 'volatile' -Command 'ipconfig /all; route print; netsh interface portproxy show all' `
        -Target (Join-Path $v 'network_config.txt') `
        -Script {
            $o = Join-Path $v 'network_config.txt'
            Save-NativeOutput -Path $o -Exe 'ipconfig.exe' -Arguments '/all' -IgnoreExitCode
            "`n==== route print ====" | Out-File -FilePath $o -Append -Encoding UTF8
            Save-NativeOutput -Path $o -Exe 'route.exe' -Arguments 'print' -Append -IgnoreExitCode
            "`n==== netsh interface portproxy show all ====" | Out-File -FilePath $o -Append -Encoding UTF8
            Save-NativeOutput -Path $o -Exe 'netsh.exe' -Arguments 'interface', 'portproxy', 'show', 'all' -Append -IgnoreExitCode
        }

    Invoke-Step -Action 'smb' -Category 'volatile' -Command 'Get-SmbShare/Session; net use' `
        -Target (Join-Path $v 'smb.txt') `
        -Script {
            $o = Join-Path $v 'smb.txt'
            '==== SmbShare ===='   | Out-File -FilePath $o -Encoding UTF8
            (Get-SmbShare -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-String) | Out-File -FilePath $o -Append -Encoding UTF8
            '==== SmbSession ===='  | Out-File -FilePath $o -Append -Encoding UTF8
            (Get-SmbSession -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-String) | Out-File -FilePath $o -Append -Encoding UTF8
            '==== net use ===='    | Out-File -FilePath $o -Append -Encoding UTF8
            Save-NativeOutput -Path $o -Exe 'net.exe' -Arguments 'use' -Append -IgnoreExitCode
        }

    # Slow, and nothing in it changes while the rest is collected.
    Invoke-Step -Action 'systeminfo' -Category 'volatile' -Command 'systeminfo' `
        -Target (Join-Path $v 'systeminfo.txt') `
        -Script { Save-NativeOutput -Path (Join-Path $v 'systeminfo.txt') -Exe 'systeminfo.exe' }

    if ($Profile -eq 'full') {
        # A library loaded from beside a legitimate program shows here and nowhere else.
        Invoke-Step -Action 'process_modules' -Category 'volatile' -Command 'Get-Process, modules' `
            -Target (Join-Path $v 'process_modules.csv') `
            -Script {
                Get-Process | ForEach-Object {
                    $p = $_
                    # Protected processes do not let anybody look.
                    try { foreach ($m in $p.Modules) { [pscustomobject]@{ ProcessId = $p.Id; Name = $p.ProcessName; Module = $m.FileName; Base = '0x{0:x}' -f [long]$m.BaseAddress; Size = $m.ModuleMemorySize } } } catch { }
                } | Export-Csv -Path (Join-Path $v 'process_modules.csv') -NoTypeInformation -Encoding UTF8
            }
        Invoke-Step -Action 'drivers' -Category 'volatile' -Command 'driverquery /v /fo csv' `
            -Target (Join-Path $v 'drivers.csv') `
            -Script { Save-NativeOutput -Path (Join-Path $v 'drivers.csv') -Exe 'driverquery.exe' -Arguments '/v', '/fo', 'csv' }
        Invoke-Step -Action 'hotfixes' -Category 'volatile' -Command 'Get-HotFix' `
            -Target (Join-Path $v 'hotfixes.csv') `
            -Script { Get-HotFix -ErrorAction SilentlyContinue | Select-Object HotFixID, Description, InstalledOn, InstalledBy | Export-Csv -Path (Join-Path $v 'hotfixes.csv') -NoTypeInformation -Encoding UTF8 }
        Invoke-Step -Action 'installed_software' -Category 'volatile' -Command 'reg Uninstall keys' `
            -Target (Join-Path $v 'installed_software.csv') `
            -Script {
                $paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                    'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
                Get-ItemProperty $paths -ErrorAction SilentlyContinue |
                    Where-Object DisplayName |
                    Select-Object DisplayName, DisplayVersion, Publisher, InstallDate |
                    Export-Csv -Path (Join-Path $v 'installed_software.csv') -NoTypeInformation -Encoding UTF8
            }
    }
}

function Collect-Memory {
    Write-Log 'Memory acquisition requested'
    $m = Join-Path $outRoot 'memory'
    New-Item -ItemType Directory -Path $m -Force | Out-Null
    $msg = 'memory acquisition not implemented in v1 (no reliable native-only path; requires a kernel driver - out of scope)'
    Write-Manifest -Action 'memory_acquire' -Command 'n/a' -Target $null -Category 'memory' `
        -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'skipped' -Message $msg
    Write-Log "  memory -> skipped: $msg" 'WARN'
}

# Every file goes in explicitly. tar.exe is not used: on names outside the ANSI code page
# (any Cyrillic or CJK file name) it crashes and leaves a corrupt archive. Compress-Archive
# is not used either: it leaves out hidden files - NTUSER.DAT and UsrClass.dat are hidden -
# without a word, and cannot take one larger than 2 GB.
function New-CollectionArchive {
    param([string]$Archive, [string[]]$Files, [string]$Leaf)
    $stream = [System.IO.File]::Open($Archive, 'Create', 'ReadWrite', 'None')
    try {
        $zip = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            foreach ($file in $Files) {
                $entry = $Leaf + '/' + $file.Substring($outRoot.Length + 1).Replace('\', '/')
                [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                    $zip, (ConvertTo-LongPath $file), $entry, [System.IO.Compression.CompressionLevel]::Optimal)
            }
        }
        finally { $zip.Dispose() }
    }
    finally { $stream.Dispose() }
}

# Read the archive back and compare it with what was collected: every hash the manifest
# recorded, and the presence and size of the rest. Returns the discrepancies.
function Test-CollectionArchive {
    param([string]$Archive, [string[]]$Files, [string]$Leaf)
    $problems = New-Object 'System.Collections.Generic.List[string]'
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Archive)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $entries = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($e in $zip.Entries) { $entries[$e.FullName.Substring($Leaf.Length + 1)] = $e }
        foreach ($rel in $script:Hashes.Keys) {
            if (-not $entries.ContainsKey($rel)) { $problems.Add("missing: $rel"); continue }
            $content = $entries[$rel].Open()
            try { $hash = [BitConverter]::ToString($sha.ComputeHash($content)).Replace('-', '').ToLower() }
            finally { $content.Dispose() }
            if ($hash -ne $script:Hashes[$rel]) { $problems.Add("content differs: $rel") }
        }
        foreach ($file in $Files) {
            $rel = $file.Substring($outRoot.Length + 1).Replace('\', '/')
            if ($script:Hashes.ContainsKey($rel)) { continue }
            if (-not $entries.ContainsKey($rel)) { $problems.Add("missing: $rel") }
            elseif ($entries[$rel].Length -ne (New-Object System.IO.FileInfo((ConvertTo-LongPath $file))).Length) { $problems.Add("size differs: $rel") }
        }
    }
    finally { $zip.Dispose(); $sha.Dispose() }
    return $problems.ToArray()
}

# Pack the collection into a single .zip and hash it (outer chain-of-custody seal). The
# working folder is only ever deleted after the archive has been read back and matched.
function Compress-Collection {
    $leaf    = Split-Path -Leaf $outRoot
    $archive = "$outRoot.zip"
    $script:FinalArtifact = $outRoot
    $claimed = $false; $packed = $false
    try {
        # Both assemblies: Windows PowerShell loads neither on its own.
        Add-Type -AssemblyName System.IO.Compression
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        # Worst case the archive is as large as the folder; better no archive than a
        # production volume filled to the brim.
        Assert-FreeSpace -Bytes $script:Counters.bytes
        if (Test-Path -LiteralPath $archive) { throw "$archive already exists" }
        Write-Log "Compressing collection -> $leaf.zip"
        # Nothing may be logged from here until the archive is verified: collection.log is
        # one of the files being packed.
        $long = ConvertTo-LongPath $outRoot
        $files = @([System.IO.Directory]::GetFiles($long, '*', [System.IO.SearchOption]::AllDirectories) | ForEach-Object { $outRoot + $_.Substring($long.Length) })
        $claimed = $true
        foreach ($path in $archive, "$archive.sha256") {
            [System.IO.File]::Create($path).Dispose()
            Protect-OutputPath $path
        }
        New-CollectionArchive -Archive $archive -Files $files -Leaf $leaf
        $packed = $true
    }
    catch {
        $script:Incomplete = $true
        Write-Log "  not compressed - keeping the uncompressed folder: $($_.Exception.Message)" 'WARN'
        return
    }
    finally {
        # Also reached on Ctrl+C: half an archive must not be left looking like a whole
        # one. Only ever our own - one that was already there is not touched.
        if ($claimed -and -not $packed) {
            foreach ($path in $archive, "$archive.sha256") { try { [System.IO.File]::Delete($path) } catch { } }
        }
    }

    try {
        $problems = @(Test-CollectionArchive -Archive $archive -Files $files -Leaf $leaf)
        $hash = Get-FileDigest $archive
        $script:FinalHash = $hash
        [System.IO.File]::WriteAllText("$archive.sha256", "$hash  $leaf.zip`n", $script:Utf8NoBom)
        $script:FinalArtifact = $archive
        Write-Log ("  archive: {0} ({1:N1} MB) sha256={2}" -f "$leaf.zip", ((Get-Item -LiteralPath $archive).Length / 1MB), $hash)
        if ($problems.Count -gt 0) { throw "$($problems.Count) file(s) do not match the collection, first: $($problems[0])" }
        Write-Log "  archive verified: $($files.Count) files"
    }
    catch {
        # An archive that could not be verified or sealed is still evidence, but the
        # operator has to be told, and the working folder is kept so nothing is lost.
        $script:Incomplete = $true
        Write-Log "  archive could not be verified: $($_.Exception.Message)" 'WARN'
        Write-Log '  keeping the working folder as well' 'WARN'
        return
    }
    if (-not $KeepFolder) {
        Write-Log '  removing working folder (use -KeepFolder to retain it)'
        try {
            # Hidden and read-only files keep those attributes in the copy.
            foreach ($f in $files) { [System.IO.File]::SetAttributes((ConvertTo-LongPath $f), 'Normal') }
            [System.IO.Directory]::Delete($long, $true)
        }
        catch { Write-Host "  could not remove ${outRoot}: $($_.Exception.Message)" }
    }
}

# ==================================================================================
#  Main
# ==================================================================================
$selected = @()
if ($Volatile) { $selected += 'volatile' }
if ($Disk) { $selected += 'disk' }
if ($Memory) { $selected += 'memory' }

Protect-OutputPath $outRoot
Write-Log "Artifact-extract $script:CollectorVersion starting on $hostName"
Write-Log "Elevated: $script:IsElevated | Profile: $Profile | Categories: $($selected -join ', ')"
Write-Log "Output: $outRoot"
if (-not $script:IsElevated) { Write-Log 'Not elevated - disk collection will be partial (steps marked degraded).' 'WARN' }
if (-not $script:CanRunNative) {
    Write-Log '****************************************************************' 'WARN'
    Write-Log 'This PowerShell host cannot launch native executables.' 'WARN'
    Write-Log 'reg / wevtutil / esentutl will all fail, so registry hives,' 'WARN'
    Write-Log 'event log exports and locked files CANNOT be collected.' 'WARN'
    if ($script:IsPackagedHost) { Write-Log 'Cause: running from a packaged (Microsoft Store) PowerShell.' 'WARN' }
    Write-Log 'Re-run from Windows PowerShell:  powershell.exe -File .\artifact-extract.ps1' 'WARN'
    Write-Log '****************************************************************' 'WARN'
    Write-Manifest -Action 'host_capability' -Command 'probe native execution' -Target $null -Category 'meta' `
        -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'degraded' `
        -Message 'host cannot launch native executables; hives/event logs/locked files unavailable'
}

# A 32-bit process on 64-bit Windows is shown SysWOW64 in place of System32: the hives,
# event logs and tasks it finds there are not the ones that matter, and nothing says so.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $script:Incomplete = $true
    Write-Log '32-bit PowerShell on 64-bit Windows: System32 is redirected, so the collection will be WRONG.' 'WARN'
    Write-Log 'Re-run from the 64-bit PowerShell.' 'WARN'
    Write-Manifest -Action 'host_capability' -Command 'process bitness' -Target $null -Category 'meta' `
        -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'error' `
        -Message '32-bit process on 64-bit Windows; System32 content is redirected to SysWOW64'
}

# Writing to the volume under investigation overwrites unallocated space, which is where
# deleted evidence lives. Sometimes there is no alternative, so it is recorded, not refused.
$freeAtStart = Get-FreeBytes
$onSource = $outRoot.StartsWith([Environment]::GetFolderPath('Windows').Substring(0, 3), [StringComparison]::OrdinalIgnoreCase)
if ($onSource) { Write-Log 'The output is on the system volume being collected from - prefer -Output on external media.' 'WARN' }

# metadata.json. Everything here is descriptive, so nothing in it may abort the run: a
# damaged WMI repository is both a plausible host state and a finding in its own right,
# and a host that cannot describe itself must still be collected from.
$os = try { Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch { $null }
$timeZoneId = try { (Get-TimeZone -ErrorAction Stop).Id } catch { $null }
$scriptHash = $null
try {
    if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath -ErrorAction SilentlyContinue)) {
        $scriptHash = (Get-FileHash -Path $PSCommandPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
    }
}
catch { Write-Log "  could not hash the running script: $($_.Exception.Message)" 'WARN' }
$metadata = [ordered]@{
    schema_version     = 1
    collector          = 'artifact-extract'
    collector_version  = $script:CollectorVersion
    collector_sha256   = $scriptHash
    host               = $hostName
    os_caption         = $os.Caption
    os_version         = $os.Version
    os_build           = $os.BuildNumber
    architecture       = $env:PROCESSOR_ARCHITECTURE
    user               = $identity.Name
    elevated           = $script:IsElevated
    timezone           = $timeZoneId
    utc_offset         = $utcOffset
    started_utc        = $script:StartUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    started_local      = (Get-Date).ToString('o')
    # Filled in when the collection closes. Still null in one that was killed.
    finished_utc       = $null
    outcome            = $null
    steps              = $null
    case_id            = if ($Case) { $Case } else { $null }
    operator           = if ($Operator) { $Operator } else { $null }
    profile            = $Profile
    categories         = $selected
    # Record the options actually used, so a collection is self-describing after the fact.
    vss_historical     = [bool]$Vss
    keep_folder        = [bool]$KeepFolder
    output_root        = $Output
    output_on_source   = $onSource
    output_free_bytes  = $freeAtStart
    ps_version         = $PSVersionTable.PSVersion.ToString()
    native_execution   = $script:CanRunNative
    packaged_host      = $script:IsPackagedHost
}
$metadataPath = Join-Path $outRoot 'metadata.json'
[System.IO.File]::WriteAllText($metadataPath, ($metadata | ConvertTo-Json -Depth 4), $script:Utf8NoBom)

# Close the manifest: note a clock change, then seal. Nothing may append to it past the
# seal, which would no longer describe the file - a run that honestly recorded something
# late would look indistinguishable from a tampered one.
function Close-Collection {
    param([string]$Outcome)
    $elapsed = $script:Clock.Elapsed.TotalSeconds
    # The two clocks disagreeing means the host's moved while we were collecting. That is
    # a chain-of-custody fact, not a cosmetic one: every timestamp written before the jump
    # is on the old clock, and an analyst correlating this collection with another source
    # has to know. So it is recorded rather than quietly absorbed.
    $wallSeconds = ((Get-Date).ToUniversalTime() - $script:StartUtc).TotalSeconds
    $skew = $wallSeconds - $elapsed
    if ([math]::Abs($skew) -gt 60) {
        Write-Manifest -Action 'clock_change' -Command 'monotonic timer vs wall clock' -Target $null `
            -Category 'meta' -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'degraded' `
            -Message ("host clock moved {0:N0}s during collection; timestamps recorded before the jump are on the earlier clock" -f $skew)
        Write-Log ("Host clock moved {0:N0}s during collection - earlier timestamps reflect the previous clock" -f $skew) 'WARN'
    }
    # The last line of the manifest carries the hash of metadata.json, so the manifest's
    # own seal covers it too.
    try {
        $metadata.finished_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        $metadata.outcome = $Outcome
        $metadata.steps = [ordered]@{ ok = $script:Counters.ok; degraded = $script:Counters.degraded
            error = $script:Counters.error; skipped = $script:Counters.skipped }
        [System.IO.File]::WriteAllText($metadataPath, ($metadata | ConvertTo-Json -Depth 4), $script:Utf8NoBom)
        Write-Manifest -Action 'collection_end' -Command $Outcome -Target $metadataPath -Category 'meta' `
            -ExitCode $null -Bytes (Get-Item -LiteralPath $metadataPath).Length -DurationMs 0 -Status 'ok' `
            -Sha256 (Get-FileHash -LiteralPath $metadataPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
    }
    catch {
        $script:Incomplete = $true
        Write-Log "  could not close metadata.json: $($_.Exception.Message)" 'WARN'
    }
    # Failing to seal must not cost the collection - it degrades to an unsealed one.
    try {
        $manifestHash = (Get-FileHash -LiteralPath $script:ManifestPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
        [System.IO.File]::WriteAllText((Join-Path $outRoot 'manifest.sha256'),
            "$manifestHash  collection_manifest.ndjson`n", $script:Utf8NoBom)
    }
    catch {
        $script:Incomplete = $true
        Write-Log "  could not seal the manifest: $($_.Exception.Message)" 'WARN'
    }
    Write-Log ("Done in {0:N1}s | ok={1} degraded={2} error={3} skipped={4} | {5:N1} MB" -f `
        $elapsed, $script:Counters.ok, $script:Counters.degraded, $script:Counters.error, `
        $script:Counters.skipped, ($script:Counters.bytes / 1MB))
}

# A failure inside a module must never cost us the whole collection: whatever was gathered
# still gets sealed and packed. Ctrl+C skips the catch but not the finally, so an
# interrupted run is sealed too; it is left unpacked, because the operator wants out.
$finished = $false
$outcome = 'interrupted'
try {
    # Volatile first: copying gigabytes changes, and outlives, what is in memory.
    if ($Volatile) { Collect-Volatile }
    if ($Disk) { Collect-Disk }
    if ($Memory) { Collect-Memory }
    $finished = $true
    $outcome = 'complete'
}
catch {
    $finished = $true
    $outcome = 'failed'
    $script:Incomplete = $true
    Write-Log "Collection stopped early: $($_.Exception.Message)" 'WARN'
    Write-Manifest -Action 'collection_error' -Command 'n/a' -Target $null -Category 'meta' `
        -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'error' `
        -Message $_.Exception.Message
}
finally {
    if (-not $finished) {
        Write-Manifest -Action 'collection_interrupted' -Command 'n/a' -Target $null -Category 'meta' `
            -ExitCode $null -Bytes 0 -Sha256 $null -DurationMs 0 -Status 'error' `
            -Message 'stopped by the operator; the step in progress may have left a partial file with no entry of its own'
        Write-Log "Interrupted - sealing what was collected in $outRoot" 'WARN'
    }
    Close-Collection -Outcome $outcome
}

Compress-Collection

Write-Host ''
Write-Host "Collection written to: $script:FinalArtifact"
if ($script:FinalHash) {
    Write-Host "SHA-256: $script:FinalHash"
    Write-Host 'Write that hash down away from this host: it is what proves the archive is this one.'
}
# Per-step detail lives in the manifest; the exit code only says whether to go and look.
# Steps marked degraded do not count: an empty log or an unregistered channel is normal.
if ($script:Counters.error -gt 0 -or $script:Incomplete -or -not $script:IsElevated) { exit 2 }
exit 0
