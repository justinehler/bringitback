# End-to-end real Windows kernel filesystem recovery tests using `bib.exe`.
#
# Uses built-in Windows `diskpart` fixed VHD images (raw disk layout + 512-byte VHD
# footer) formatted and mounted by the real Windows NTFS / exFAT / FAT32 drivers.
# Populates nested files, deletes targets via `Remove-Item`, detaches cleanly, and
# verifies byte-for-byte SHA-256 recovery through `bib.exe` (plus a real Windows NTFS
# quick-format recovery test).
param(
    [string]$BibPath = "target\release\bib.exe"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $BibPath)) {
    throw "bib binary not found at $BibPath"
}
$Bib = (Resolve-Path $BibPath).Path
$Work = Join-Path ([System.IO.Path]::GetTempPath()) ("bib-real-win-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $Work | Out-Null
$AttachedVhds = [System.Collections.Generic.List[string]]::new()

function Invoke-Diskpart {
    param([string[]]$Commands)
    $scriptFile = Join-Path $Work ("dp-" + [System.Guid]::NewGuid().ToString("N") + ".txt")
    Set-Content -Path $scriptFile -Value ($Commands -join "`r`n") -Encoding ASCII
    $output = & diskpart /s $scriptFile 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host ($output -join "`n")
        throw "diskpart failed with exit code $LASTEXITCODE"
    }
    return $output
}

function Detach-VhdSafe {
    param([string]$VhdPath)
    if (Test-Path $VhdPath) {
        try {
            Invoke-Diskpart @(
                "select vdisk file=`"$VhdPath`"",
                "detach vdisk"
            ) | Out-Null
        } catch {
            # Already detached
        }
    }
}

function New-DeterministicPayload {
    param([string]$Seed, [int]$SizeBytes, [string]$DestPath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $buf = New-Object byte[] $SizeBytes
    $seedBytes = [System.Text.Encoding]::UTF8.GetBytes($Seed)
    $offset = 0
    $ctr = 0
    while ($offset -lt $SizeBytes) {
        $ctrBytes = [BitConverter]::GetBytes($ctr)
        $inputBytes = New-Object byte[] ($seedBytes.Length + 4)
        [Array]::Copy($seedBytes, 0, $inputBytes, 0, $seedBytes.Length)
        [Array]::Copy($ctrBytes, 0, $inputBytes, $seedBytes.Length, 4)
        $hash = $sha.ComputeHash($inputBytes)
        $take = [Math]::Min($hash.Length, $SizeBytes - $offset)
        [Array]::Copy($hash, 0, $buf, $offset, $take)
        $offset += $take
        $ctr++
    }
    [System.IO.File]::WriteAllBytes($DestPath, $buf)
}

function New-ValidPng {
    param([string]$DestPath)
    # Use Python (preinstalled on windows-latest) to generate a valid 64x64 PNG
    $py = @"
import struct, zlib, sys
w, h = 64, 64
def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
raw = bytearray()
for y in range(h):
    raw.append(0)
    for x in range(w):
        raw.extend(((x * 4) & 255, (y * 4) & 255, ((x + y) * 2) & 255))
png = (
    b"\x89PNG\r\n\x1a\n"
    + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    + chunk(b"IDAT", zlib.compress(bytes(raw), 6))
    + chunk(b"IEND", b"")
)
with open(sys.argv[1], "wb") as f:
    f.write(png)
"@
    & python -c $py $DestPath
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to generate test PNG"
    }
}

function Get-Sha256 {
    param([string]$Path)
    return (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-RecoveredSha {
    param([string]$Dir, [string]$ExpectedSha, [string]$Label)
    $files = Get-ChildItem -Path $Dir -Recurse -File -ErrorAction SilentlyContinue
    foreach ($f in $files) {
        $h = Get-Sha256 $f.FullName
        if ($h -eq $ExpectedSha) {
            $rel = $f.FullName.Substring($Dir.Length).TrimStart('\')
            Write-Host "  OK [$Label]: verified SHA-256 $ExpectedSha -> $rel"
            return
        }
    }
    Write-Host "FAIL [$Label]: expected SHA-256 $ExpectedSha not found in $Dir"
    Write-Host "Recovered files:"
    foreach ($f in $files) {
        $fh = Get-Sha256 $f.FullName
        Write-Host ("  " + $f.FullName + " (" + $f.Length + " bytes, sha256=" + $fh + ")")
        if ($f.Length -le 256) {
            $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
            $hex = ($bytes | ForEach-Object { $_.ToString("x2") }) -join " "
            Write-Host ("    hex: " + $hex)
        }
    }
    throw "Recovery assertion failed for $Label"
}

function Get-FreeDriveLetter {
    $used = (Get-PSDrive -PSProvider FileSystem).Name
    foreach ($c in @('R','S','T','U','V','W','X','Y','Z')) {
        if ($used -notcontains $c) { return $c }
    }
    throw "No free drive letter available"
}

function Test-WindowsFs {
    param([string]$FsName, [string]$DiskpartFs, [int]$SizeMb)
    Write-Host ""
    Write-Host "================================================================"
    Write-Host "==> Testing real Windows kernel $FsName ($SizeMb MB fixed VHD)"
    Write-Host "================================================================"

    $imgDir = Join-Path $Work "images"
    $sessDir = Join-Path $Work "sessions"
    $vhd = Join-Path $imgDir "$FsName.vhd"
    $sess = Join-Path $sessDir "$FsName.bibscan"
    $outAll = Join-Path $Work "recovered\$FsName-all"
    $outDel = Join-Path $Work "recovered\$FsName-del"
    New-Item -ItemType Directory -Force -Path $imgDir, $sessDir, $outAll, $outDel | Out-Null

    $letter = Get-FreeDriveLetter
    $AttachedVhds.Add($vhd)
    Invoke-Diskpart @(
        "create vdisk file=`"$vhd`" maximum=$SizeMb type=fixed",
        "select vdisk file=`"$vhd`"",
        "attach vdisk",
        "create partition primary",
        "format fs=$DiskpartFs label=BIB_$FsName quick",
        "assign letter=$letter"
    ) | Out-Null

    $root = "${letter}:\"
    New-Item -ItemType Directory -Path (Join-Path $root "Documents\Notes"), (Join-Path $root "Media"), (Join-Path $root "Trash") | Out-Null

    $liveTxt = Join-Path $Work "$FsName-live.txt"
    $liveBin = Join-Path $Work "$FsName-live.bin"
    $delSmall = Join-Path $Work "$FsName-del-small.txt"
    $delLarge = Join-Path $Work "$FsName-del-large.bin"
    $delPng = Join-Path $Work "$FsName-del-photo.png"

    Set-Content -Path $liveTxt -Value "BringItBack real Windows $FsName live text.`nLine two." -NoNewline -Encoding UTF8
    New-DeterministicPayload "$FsName-live" 98304 $liveBin
    Set-Content -Path $delSmall -Value "Deleted small resident/short file on Windows $FsName." -NoNewline -Encoding UTF8
    New-DeterministicPayload "$FsName-deleted" 163840 $delLarge
    New-ValidPng $delPng

    $shaLiveTxt = Get-Sha256 $liveTxt
    $shaLiveBin = Get-Sha256 $liveBin
    $shaDelSmall = Get-Sha256 $delSmall
    $shaDelLarge = Get-Sha256 $delLarge
    $shaDelPng = Get-Sha256 $delPng

    Copy-Item $liveTxt (Join-Path $root "Documents\Notes\readme.txt")
    Copy-Item $liveBin (Join-Path $root "Media\archive-live.bin")
    Copy-Item $delSmall (Join-Path $root "Documents\deleted-note.txt")
    Copy-Item $delLarge (Join-Path $root "Trash\deleted-payload.bin")
    Copy-Item $delPng (Join-Path $root "Media\deleted-photo.png")

    # Flush Windows Cache Manager to the VHD (detach & re-attach guarantees all file
    # data and resident MFT attributes actually hit disk before deletion, just like real
    # files deleted after being saved).
    Write-VolumeCache -DriveLetter $letter
    Detach-VhdSafe $vhd
    Start-Sleep -Milliseconds 300
    Invoke-Diskpart @(
        "select vdisk file=`"$vhd`"",
        "attach vdisk",
        "select partition 1",
        "assign letter=$letter"
    ) | Out-Null

    # Delete target files through the real Windows kernel
    Remove-Item -Force (Join-Path $root "Documents\deleted-note.txt")
    Remove-Item -Force (Join-Path $root "Trash\deleted-payload.bin")
    Remove-Item -Force (Join-Path $root "Media\deleted-photo.png")
    Write-VolumeCache -DriveLetter $letter

    Detach-VhdSafe $vhd
    Start-Sleep -Milliseconds 500

    Write-Host "  Running: bib inspect $vhd"
    & $Bib inspect $vhd
    if ($LASTEXITCODE -ne 0) { throw "bib inspect failed on $FsName" }

    Write-Host "  Running: bib scan -m deep $vhd"
    & $Bib scan -m deep -s $sess $vhd
    if ($LASTEXITCODE -ne 0) { throw "bib scan failed on $FsName" }

    Write-Host "  Running: bib recover (all + deleted-only)"
    & $Bib recover $sess --full-paths -o $outAll
    if ($LASTEXITCODE -ne 0) { throw "bib recover (all) failed on $FsName" }
    & $Bib recover $sess --deleted-only --full-paths -o $outDel
    if ($LASTEXITCODE -ne 0) { throw "bib recover (deleted-only) failed on $FsName" }

    Assert-RecoveredSha $outAll $shaLiveTxt "$FsName live text"
    Assert-RecoveredSha $outAll $shaLiveBin "$FsName live binary"
    Assert-RecoveredSha $outDel $shaDelSmall "$FsName deleted small text"
    Assert-RecoveredSha $outDel $shaDelLarge "$FsName deleted 160 KiB binary"
    Assert-RecoveredSha $outDel $shaDelPng "$FsName deleted PNG"

    if ($FsName -eq "NTFS") {
        Write-Host ""
        Write-Host "================================================================"
        Write-Host "==> Testing real Windows NTFS Quick Format -> Full Recovery"
        Write-Host "================================================================"
        $letter2 = Get-FreeDriveLetter
        Invoke-Diskpart @(
            "select vdisk file=`"$vhd`"",
            "attach vdisk",
            "select partition 1",
            "format fs=ntfs label=BIB_REFORMATTED quick",
            "assign letter=$letter2"
        ) | Out-Null
        Detach-VhdSafe $vhd
        Start-Sleep -Milliseconds 500

        $sessQf = Join-Path $sessDir "ntfs-qf.bibscan"
        $outQf = Join-Path $Work "recovered\ntfs-qf"
        New-Item -ItemType Directory -Force -Path $outQf | Out-Null

        & $Bib scan -m full -s $sessQf $vhd
        if ($LASTEXITCODE -ne 0) { throw "bib scan -m full failed on quick-formatted NTFS" }
        & $Bib recover $sessQf --deleted-only -o $outQf
        if ($LASTEXITCODE -ne 0) { throw "bib recover failed on quick-formatted NTFS" }

        Assert-RecoveredSha $outQf $shaDelPng "Windows NTFS quick-format carved PNG"
    }
}

try {
    Test-WindowsFs -FsName "NTFS"  -DiskpartFs "ntfs"  -SizeMb 64
    Test-WindowsFs -FsName "exFAT" -DiskpartFs "exfat" -SizeMb 64
    Test-WindowsFs -FsName "FAT32" -DiskpartFs "fat32" -SizeMb 64
    Write-Host ""
    Write-Host "ALL REAL WINDOWS KERNEL FILESYSTEM RECOVERY TESTS PASSED!"
} finally {
    foreach ($v in $AttachedVhds) {
        Detach-VhdSafe $v
    }
    Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue
    $global:LASTEXITCODE = 0
}
