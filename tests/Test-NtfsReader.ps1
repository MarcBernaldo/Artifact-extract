<#
    Regression test for the raw NTFS reader in artifact-extract.ps1.

    Raw volume access needs elevation and a real disk, so the reader is exercised here
    against a synthetic volume image instead: a hand-built boot sector plus one MFT
    record whose $DATA attribute has a fragmented, partly sparse run list. Everything
    the reader has to get right - boot geometry, the signed clusters-per-record byte,
    the update sequence array, negative relative cluster offsets, sparse runs, the
    trailing partial cluster - is checked byte for byte.

    Run unelevated:  powershell -File tests\Test-NtfsReader.ps1
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Failures = 0
function Assert-Equal {
    param($Expected, $Actual, [string]$What)
    if ($Expected -eq $Actual) { Write-Host "  PASS  $What" -ForegroundColor Green }
    else { Write-Host "  FAIL  $What  (expected '$Expected', got '$Actual')" -ForegroundColor Red; $script:Failures++ }
}
function Assert-Throws {
    param([scriptblock]$Script, [string]$Match, [string]$What)
    try { & $Script; Write-Host "  FAIL  $What  (no error raised)" -ForegroundColor Red; $script:Failures++ }
    catch {
        if ($_.Exception.Message -like "*$Match*") { Write-Host "  PASS  $What" -ForegroundColor Green }
        else { Write-Host "  FAIL  $What  (message was '$($_.Exception.Message)')" -ForegroundColor Red; $script:Failures++ }
    }
}

# Pull the reader functions out of the collector without running it.
$collector = Join-Path (Split-Path -Parent $PSScriptRoot) 'artifact-extract.ps1'
if (-not (Test-Path -LiteralPath $collector)) { throw "collector not found at $collector" }
$wanted = 'Read-RawBytes', 'Open-NtfsVolume', 'Invoke-NtfsFixup', 'Get-NtfsDataRuns', 'Export-NtfsMetafile',
    'Read-MftRecord', 'Read-NtfsRuns', 'Get-NtfsAttributeList', 'Get-NtfsStream', 'Find-NtfsIndexEntry', 'Get-NtfsChildRecord'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($collector, [ref]$null, [ref]$null)
$defs = $ast.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $wanted -contains $n.Name
    }, $true)
if ($defs.Count -ne $wanted.Count) { throw "expected $($wanted.Count) reader functions, found $($defs.Count)" }
. ([scriptblock]::Create((($defs | ForEach-Object { $_.Extent.Text }) -join "`n")))

# --- Build the synthetic volume ---------------------------------------------------
$SECTOR = 512; $SPC = 8; $CLUSTER = $SECTOR * $SPC   # 4096
$MFT_LCN = 4; $RECSIZE = 1024
$img = New-Object byte[] (16 * $CLUSTER)

# Boot sector: NTFS signature, geometry, MFT location, and 0xF6 as the signed
# clusters-per-MFT-record byte (-10 -> 2^10 -> 1024-byte records).
[System.Text.Encoding]::ASCII.GetBytes('NTFS    ').CopyTo($img, 3)
[BitConverter]::GetBytes([uint16]$SECTOR).CopyTo($img, 0x0B)
$img[0x0D] = [byte]$SPC
[BitConverter]::GetBytes([long]$MFT_LCN).CopyTo($img, 0x30)
$img[0x40] = 0xF6

# MFT record 0
$rec = $MFT_LCN * $CLUSTER
[System.Text.Encoding]::ASCII.GetBytes('FILE').CopyTo($img, $rec)
[BitConverter]::GetBytes([uint16]0x30).CopyTo($img, $rec + 0x04)   # USA offset
[BitConverter]::GetBytes([uint16]3).CopyTo($img, $rec + 0x06)      # USA count (1 + 2 sectors)
[BitConverter]::GetBytes([uint16]0x38).CopyTo($img, $rec + 0x14)   # first attribute
# Update sequence array: the sequence number sits at the end of every sector, and the
# bytes it displaced are parked here for the reader to put back.
[BitConverter]::GetBytes([uint16]0x0001).CopyTo($img, $rec + 0x30)
[BitConverter]::GetBytes([uint16]0xBEEF).CopyTo($img, $rec + 0x32)
[BitConverter]::GetBytes([uint16]0xF00D).CopyTo($img, $rec + 0x34)
[BitConverter]::GetBytes([uint16]0x0001).CopyTo($img, $rec + (1 * $SECTOR) - 2)
[BitConverter]::GetBytes([uint16]0x0001).CopyTo($img, $rec + (2 * $SECTOR) - 2)

# Non-resident $DATA attribute
$REAL_SIZE = 16000                                  # 3 clusters + a short tail
$a = $rec + 0x38
[BitConverter]::GetBytes([uint32]0x80).CopyTo($img, $a + 0x00)
[BitConverter]::GetBytes([uint32]0x50).CopyTo($img, $a + 0x04)     # attribute length
$img[$a + 0x08] = 1                                                # non-resident
$img[$a + 0x09] = 0                                                # unnamed stream
[BitConverter]::GetBytes([uint16]0x40).CopyTo($img, $a + 0x20)     # run list offset
[BitConverter]::GetBytes([long]($CLUSTER * 4)).CopyTo($img, $a + 0x28)
[BitConverter]::GetBytes([long]$REAL_SIZE).CopyTo($img, $a + 0x30)

# Run list: 2 clusters at LCN 10, 1 sparse cluster, then 1 cluster at LCN 6 -
# encoded as the relative offset -4, which is the sign extension the reader must handle.
$runs = [byte[]]@(0x11, 0x02, 0x0A, 0x01, 0x01, 0x11, 0x01, 0xFC, 0x00)
$runs.CopyTo($img, $a + 0x40)

# Cluster payloads
foreach ($c in @(@{L = 10; V = 0xAA }, @{L = 11; V = 0xBB }, @{L = 6; V = 0xCC })) {
    for ($i = 0; $i -lt $CLUSTER; $i++) { $img[($c.L * $CLUSTER) + $i] = [byte]$c.V }
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("ntfs-test-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
$imgPath = Join-Path $tmp 'volume.img'
$outPath = Join-Path $tmp 'mft.bin'
[System.IO.File]::WriteAllBytes($imgPath, $img)

try {
    Write-Host "`nNTFS reader" -ForegroundColor Cyan

    $vol = Open-NtfsVolume -Path $imgPath
    try {
        Assert-Equal 512 $vol.BytesPerSector 'boot sector: bytes per sector'
        Assert-Equal 4096 $vol.ClusterSize 'boot sector: cluster size'
        Assert-Equal 1024 $vol.RecordSize 'boot sector: 0xF6 read as signed -10 -> 1024-byte records'
        Assert-Equal ($MFT_LCN * $CLUSTER) $vol.MftOffset 'boot sector: MFT offset'

        $raw = Read-RawBytes -Vol $vol -Offset $vol.MftOffset -Count $vol.RecordSize
        Assert-Equal 'FILE' ([System.Text.Encoding]::ASCII.GetString($raw, 0, 4)) 'record 0 is a FILE record'

        $fixed = Invoke-NtfsFixup -Record $raw
        Assert-Equal 0xBEEF ([BitConverter]::ToUInt16($fixed, (1 * $SECTOR) - 2)) 'fixup: sector 1 tail restored'
        Assert-Equal 0xF00D ([BitConverter]::ToUInt16($fixed, (2 * $SECTOR) - 2)) 'fixup: sector 2 tail restored'

        $data = Get-NtfsDataRuns -Record $fixed -StreamName ''
        Assert-Equal $REAL_SIZE $data.RealSize 'data runs: real size'
        Assert-Equal 3 $data.Runs.Count 'data runs: run count'
        Assert-Equal 10 $data.Runs[0].Lcn 'data runs: first run cluster'
        Assert-Equal -1 $data.Runs[1].Lcn 'data runs: sparse run flagged'
        Assert-Equal 6 $data.Runs[2].Lcn 'data runs: negative relative offset sign-extended'

        Export-NtfsMetafile -Vol $vol -RecordNumber 0 -StreamName '' -Target $outPath
        $got = [System.IO.File]::ReadAllBytes($outPath)
        Assert-Equal $REAL_SIZE $got.Length 'export: size matches the real size, not the allocated size'

        $expected = New-Object byte[] $REAL_SIZE
        for ($i = 0; $i -lt $CLUSTER; $i++) { $expected[$i] = 0xAA }
        for ($i = 0; $i -lt $CLUSTER; $i++) { $expected[$CLUSTER + $i] = 0xBB }
        # third cluster stays zero - the sparse run
        for ($i = 3 * $CLUSTER; $i -lt $REAL_SIZE; $i++) { $expected[$i] = 0xCC }
        $same = $true
        for ($i = 0; $i -lt $REAL_SIZE; $i++) { if ($got[$i] -ne $expected[$i]) { $same = $false; break } }
        Assert-Equal $true $same 'export: content matches run list (data + sparse hole + partial tail)'
    }
    finally { $vol.Stream.Dispose() }

    # A run list that does not cover the whole file must be reported, never written out
    # as if it were complete.
    Write-Host "`nShort run list" -ForegroundColor Cyan
    [BitConverter]::GetBytes([long]999999).CopyTo($img, $a + 0x30)
    [System.IO.File]::WriteAllBytes($imgPath, $img)
    $vol2 = Open-NtfsVolume -Path $imgPath
    try {
        Assert-Throws { Export-NtfsMetafile -Vol $vol2 -RecordNumber 0 -StreamName '' -Target $outPath } `
            'incomplete' 'export: truncated extraction raises instead of passing silently'
    }
    finally { $vol2.Stream.Dispose() }

    Write-Host "`nDamaged record" -ForegroundColor Cyan
    [BitConverter]::GetBytes([long]$REAL_SIZE).CopyTo($img, $a + 0x30)
    $img[$rec + (2 * $SECTOR) - 2] = 0x77
    [System.IO.File]::WriteAllBytes($imgPath, $img)
    $vol3 = Open-NtfsVolume -Path $imgPath
    try {
        Assert-Throws { Export-NtfsMetafile -Vol $vol3 -RecordNumber 0 -StreamName '' -Target $outPath } `
            'check value mismatch in sector 2' 'fixup: a torn record is refused'
    }
    finally { $vol3.Stream.Dispose() }

    # A fragmented $MFT: record 0 holds only the first run and an $ATTRIBUTE_LIST; the rest
    # is described by record 5, which itself lies in the second fragment. Clusters are 512
    # bytes here, so a 1024-byte record takes two of them.
    foreach ($resident in $true, $false) {
        Write-Host "`n`$ATTRIBUTE_LIST ($(if ($resident) { 'resident' } else { 'non-resident' }))" -ForegroundColor Cyan
        $frag = New-Object byte[] (64 * 512)
        for ($i = 0; $i -lt $frag.Length; $i++) { $frag[$i] = [byte]([math]::Floor($i / 512) + 1) }
        [Array]::Clear($frag, 0, 512)
        [System.Text.Encoding]::ASCII.GetBytes('NTFS    ').CopyTo($frag, 3)
        [BitConverter]::GetBytes([uint16]512).CopyTo($frag, 0x0B); $frag[0x0D] = 1
        [BitConverter]::GetBytes([long]4).CopyTo($frag, 0x30); $frag[0x40] = 0xF6
        # Pieces of the $MFT: VCN 0-7 at cluster 4 (records 0-3), 8-11 at 30 (records 4-5),
        # 12-15 at 20.
        $entries = foreach ($e in @(0, 0), @(8, 1), @(12, 5)) {
            $b = New-Object byte[] 0x20
            [BitConverter]::GetBytes([uint32]0x80).CopyTo($b, 0); [BitConverter]::GetBytes([uint16]0x20).CopyTo($b, 4)
            $b[7] = 0x1A; [BitConverter]::GetBytes([long]$e[0]).CopyTo($b, 8)
            # A reuse count in the top 16 bits, which is not part of the record number.
            [BitConverter]::GetBytes([long]($e[1] -bor (3L -shl 48))).CopyTo($b, 0x10)
            , $b
        }
        $list = [byte[]]($entries | ForEach-Object { $_ })
        function New-DataAttribute([long]$Vcn, [long]$Size, [byte[]]$Runs, [int]$Type = 0x80) {
            $b = New-Object byte[] 0x50
            [BitConverter]::GetBytes([uint32]$Type).CopyTo($b, 0); [BitConverter]::GetBytes([uint32]0x50).CopyTo($b, 4)
            $b[8] = 1; [BitConverter]::GetBytes($Vcn).CopyTo($b, 0x10)
            [BitConverter]::GetBytes([uint16]0x40).CopyTo($b, 0x20)
            [BitConverter]::GetBytes($Size).CopyTo($b, 0x30); $Runs.CopyTo($b, 0x40)
            return , $b
        }
        function Set-Record([int]$Offset, [byte[]]$Attributes) {
            [Array]::Clear($frag, $Offset, 1024)
            [System.Text.Encoding]::ASCII.GetBytes('FILE').CopyTo($frag, $Offset)
            [BitConverter]::GetBytes([uint16]0x30).CopyTo($frag, $Offset + 4)
            [BitConverter]::GetBytes([uint16]3).CopyTo($frag, $Offset + 6)
            [BitConverter]::GetBytes([uint16]0x38).CopyTo($frag, $Offset + 0x14)
            $Attributes.CopyTo($frag, $Offset + 0x38)
            [BitConverter]::GetBytes([uint32]::MaxValue).CopyTo($frag, $Offset + 0x38 + $Attributes.Length)
            foreach ($end in 510, 1022) { $frag[$Offset + $end] = 0; $frag[$Offset + $end + 1] = 0 }
        }
        if ($resident) {
            $attrList = New-Object byte[] (0x18 + $list.Length)
            [BitConverter]::GetBytes([uint32]0x20).CopyTo($attrList, 0); [BitConverter]::GetBytes([uint32]$attrList.Length).CopyTo($attrList, 4)
            [BitConverter]::GetBytes([uint32]$list.Length).CopyTo($attrList, 0x10); [BitConverter]::GetBytes([uint16]0x18).CopyTo($attrList, 0x14)
            $list.CopyTo($attrList, 0x18)
        }
        else {
            $attrList = New-DataAttribute 0 $list.Length ([byte[]]@(0x11, 1, 50, 0)) 0x20
            $list.CopyTo($frag, 50 * 512)
        }
        $total = (16 * 512) - 100
        Set-Record (4 * 512) ([byte[]]($attrList + (New-DataAttribute 0 $total ([byte[]]@(0x11, 8, 4, 0)))))
        Set-Record (6 * 512) (New-DataAttribute 8 0 ([byte[]]@(0x11, 4, 30, 0)))
        Set-Record (32 * 512) (New-DataAttribute 12 0 ([byte[]]@(0x11, 4, 20, 0)))
        [System.IO.File]::WriteAllBytes($imgPath, $frag)
        $want = New-Object byte[] $total
        [Array]::Copy($frag, 4 * 512, $want, 0, 8 * 512); [Array]::Copy($frag, 30 * 512, $want, 8 * 512, 4 * 512)
        [Array]::Copy($frag, 20 * 512, $want, 12 * 512, (4 * 512) - 100)
        $vol4 = Open-NtfsVolume -Path $imgPath
        try { Export-NtfsMetafile -Vol $vol4 -RecordNumber 0 -StreamName '' -Target $outPath } finally { $vol4.Stream.Dispose() }
        Assert-Equal ([BitConverter]::ToString($want)) ([BitConverter]::ToString([System.IO.File]::ReadAllBytes($outPath))) 'every piece is found, through a record that is in a later one'
    }

    # The change journal: found by name in the index of $Extend (record 11), which is in the
    # record itself or in a block apart, and saved without the part Windows already freed.
    # Clusters of 512 bytes, the $MFT at cluster 4, blocks of the index of 1024 bytes.
    function New-IndexEntry([long]$Record, [string]$Name) {
        $len = [int][math]::Ceiling((0x52 + 2 * $Name.Length) / 8) * 8
        $b = New-Object byte[] $len
        [BitConverter]::GetBytes([long]($Record -bor (7L -shl 48))).CopyTo($b, 0)
        [BitConverter]::GetBytes([uint16]$len).CopyTo($b, 8); [BitConverter]::GetBytes([uint16](0x42 + 2 * $Name.Length)).CopyTo($b, 10)
        $b[0x50] = $Name.Length; [System.Text.Encoding]::Unicode.GetBytes($Name).CopyTo($b, 0x52)
        return , $b
    }
    function New-IndexNode([byte[]]$Entries) {
        $b = New-Object byte[] (0x10 + $Entries.Length + 0x10)
        [BitConverter]::GetBytes([uint32]0x10).CopyTo($b, 0); [BitConverter]::GetBytes([uint32]$b.Length).CopyTo($b, 4)
        $Entries.CopyTo($b, 0x10); $b[0x10 + $Entries.Length + 8] = 0x10; $b[0x10 + $Entries.Length + 12] = 2
        return , $b
    }
    function New-NamedAttribute([int]$Type, [string]$Name, [byte[]]$Value, [long]$Size = -1) {
        # Resident, or with -Size a run list.
        $n = [System.Text.Encoding]::Unicode.GetBytes($Name); $start = if ($Size -ge 0) { 0x40 } else { 0x18 }
        $at = $start + [int][math]::Ceiling($n.Length / 8) * 8
        $b = New-Object byte[] ([int][math]::Ceiling(($at + $Value.Length) / 8) * 8)
        [BitConverter]::GetBytes([uint32]$Type).CopyTo($b, 0); [BitConverter]::GetBytes([uint32]$b.Length).CopyTo($b, 4)
        $b[9] = $Name.Length; [BitConverter]::GetBytes([uint16]$start).CopyTo($b, 10); $n.CopyTo($b, $start); $Value.CopyTo($b, $at)
        if ($Size -ge 0) { $b[8] = 1; [BitConverter]::GetBytes([uint16]$at).CopyTo($b, 0x20); [BitConverter]::GetBytes($Size).CopyTo($b, 0x30) }
        else { [BitConverter]::GetBytes([uint32]$Value.Length).CopyTo($b, 0x10); [BitConverter]::GetBytes([uint16]$at).CopyTo($b, 0x14) }
        return , $b
    }
    foreach ($small in $true, $false) {
        Write-Host "`n`$UsnJrnl (index $(if ($small) { 'in the record' } else { 'in blocks' }))" -ForegroundColor Cyan
        $frag = New-Object byte[] (64 * 512)
        [System.Text.Encoding]::ASCII.GetBytes('NTFS    ').CopyTo($frag, 3)
        [BitConverter]::GetBytes([uint16]512).CopyTo($frag, 0x0B); $frag[0x0D] = 1
        [BitConverter]::GetBytes([long]4).CopyTo($frag, 0x30); $frag[0x40] = 0xF6
        $entries = [byte[]]((New-IndexEntry 24 '$ObjId') + (New-IndexEntry 13 '$UsnJrnl'))
        $rootValue = New-Object byte[] 0x10; [BitConverter]::GetBytes([uint32]1024).CopyTo($rootValue, 8)
        if ($small) { $attributes = New-NamedAttribute 0x90 '$I30' ([byte[]]($rootValue + (New-IndexNode $entries))) }
        else {
            # The first block is not in use; the second has the entries, and a check value to undo.
            $attributes = [byte[]]((New-NamedAttribute 0x90 '$I30' ([byte[]]($rootValue + (New-IndexNode @())))) + (New-NamedAttribute 0xA0 '$I30' ([byte[]]@(0x11, 4, 40, 0)) 2048))
            $block = 42 * 512
            [System.Text.Encoding]::ASCII.GetBytes('INDX').CopyTo($frag, $block); $frag[$block + 4] = 0x28; $frag[$block + 6] = 3
            $node = New-IndexNode $entries; $node[0] = 0x20; [BitConverter]::GetBytes([uint32]($node.Length + 0x10)).CopyTo($node, 4)
            [Array]::Copy($node, 0, $frag, $block + 0x18, 0x10); [Array]::Copy($node, 0x10, $frag, $block + 0x38, $node.Length - 0x10)
            $frag[$block + 0x28] = 9; $frag[$block + 510] = 9; $frag[$block + 1022] = 9
        }
        Set-Record ((4 + 22) * 512) $attributes
        # 1000 clusters freed, two with data, one empty in between, one with data.
        Set-Record ((4 + 26) * 512) (New-NamedAttribute 0x80 '$J' ([byte[]]@(0x02, 0xE8, 0x03, 0x11, 2, 50, 0x01, 1, 0x11, 1, 5, 0)) (1004 * 512 - 12))
        foreach ($c in 50, 51, 55) { for ($i = 0; $i -lt 512; $i++) { $frag[$c * 512 + $i] = $c } }
        [System.IO.File]::WriteAllBytes($imgPath, $frag)
        $vol6 = Open-NtfsVolume -Path $imgPath
        try {
            $n = Get-NtfsChildRecord -Vol $vol6 -Folder 11 -Name '$UsnJrnl'
            Assert-Equal 13 $n 'its record is found by name'
            Assert-Equal $true ($null -eq (Get-NtfsChildRecord -Vol $vol6 -Folder 11 -Name '$Other')) 'and a name that is not there is not'
            Export-NtfsMetafile -Vol $vol6 -RecordNumber 13 -StreamName '$J' -Target $outPath -SkipHole
        }
        finally { $vol6.Stream.Dispose() }
        $want = New-Object byte[] (4 * 512 - 12)
        [Array]::Copy($frag, 50 * 512, $want, 0, 1024); [Array]::Copy($frag, 55 * 512, $want, 3 * 512, 500)
        Assert-Equal ([BitConverter]::ToString($want)) ([BitConverter]::ToString([System.IO.File]::ReadAllBytes($outPath))) 'saved without the freed beginning, and with the hole in the middle'
    }

    # The $MFT on a real volume runs to several GB, and a bound that is not 64-bit throws
    # part-way. Hence a stand-in device: 5 GB long, of zeros, that keeps nothing.
    Write-Host "`nOver 4 GB" -ForegroundColor Cyan
    $img[$rec + (2 * $SECTOR) - 2] = 1
    $img[0x0D] = 0xF1                                       # 2^15 sectors: 16 MB clusters
    [BitConverter]::GetBytes([long]0).CopyTo($img, 0x30)
    [System.IO.File]::WriteAllBytes($imgPath, $img)
    $vol5 = Open-NtfsVolume -Path $imgPath
    try {
        Assert-Equal (16MB) $vol5.ClusterSize 'boot sector: cluster size over 64 KB'
        # 320 clusters, all sparse: nothing is read, and writing is cut short by the target.
        $vol5.MftOffset = $rec
        [BitConverter]::GetBytes([long]5GB).CopyTo($img, $a + 0x30)
        ([byte[]]@(0x02, 0x40, 0x01, 0x00)).CopyTo($img, $a + 0x40)
        $vol5.Stream.Dispose(); [System.IO.File]::WriteAllBytes($imgPath, $img)
        $vol5.Stream = [System.IO.File]::OpenRead($imgPath)
        $body = ($defs | Where-Object { $_.Name -eq 'Export-NtfsMetafile' }).Extent.Text
        if (-not $body.Contains('[System.IO.File]::Create($Target)')) { throw 'the reader no longer opens its target the way this test replaces' }
        $script:Written = 0L
        $sink = New-Object PSObject
        $sink | Add-Member ScriptMethod Write { param($b, $o, $n) $script:Written += $n }
        $sink | Add-Member ScriptMethod Dispose { }
        . ([scriptblock]::Create($body.Replace('[System.IO.File]::Create($Target)', '$sink')))
        Export-NtfsMetafile -Vol $vol5 -RecordNumber 0 -StreamName '' -Target 'unused'
        Assert-Equal 5GB $script:Written 'copy loop: 5 GB in one run'
    }
    finally { $vol5.Stream.Dispose() }
}
finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }

if ($script:Failures -gt 0) { Write-Host "`n$script:Failures test(s) failed`n" -ForegroundColor Red; exit 1 }
Write-Host "`nAll tests passed`n" -ForegroundColor Green
