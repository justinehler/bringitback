# Multi-GB real Windows kernel filesystem (NTFS, exFAT, FAT32) stress & scale suite for `bib.exe`.
#
# Uses built-in Windows `diskpart` fixed VHDX images mounted through the real Windows kernel
# drivers, `stress_gen.py` for multi-round fragmented workloads + SHA-256 verification, and
# emits Markdown scorecard rows to stdout and $env:GITHUB_STEP_SUMMARY.
#
# Usage:
#   .\scripts\stress-windows.ps1 -BibPath target\release\bib.exe -Scenario windows-ntfs-fragmented -Scale standard
#
# Scenarios:
#   windows-ntfs-fragmented
#   windows-ntfs-quickformat-carve
#   windows-exfat-fat32
#   all
param(
    [string]$BibPath = "target\release\bib.exe",
    [ValidateSet("windows-ntfs-fragmented", "windows-ntfs-quickformat-carve", "windows-exfat-fat32", "all")]
    [string]$Scenario = "all",
    [ValidateSet("standard", "extreme")]
    [string]$Scale = "standard"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $BibPath)) {
    throw "bib binary not found at $BibPath"
}
$Bib = (Resolve-Path $BibPath).Path
$Gen = Join-Path $PSScriptRoot "stress_gen.py"
if (-not (Test-Path $Gen)) {
    throw "stress_gen.py not found at $Gen"
}

$TempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
$Work = Join-Path $TempRoot ("bib-stress-win-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $Work | Out-Null
$AttachedVhds = [System.Collections.Generic.List[string]]::new()

# Disable TRIM/UNMAP notifications during quick-format stress tests so Windows virtual disk
# drivers don't zero free blocks on quick-format (simulating a non-TRIM HDD / USB drive).
try {
    & fsutil behavior set DisableDeleteNotify 1 | Out-Null
    & fsutil behavior set DisableDeleteNotify NTFS 1 | Out-Null
} catch {
    # Non-admin local run; continue without modifying host setting.
}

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

function Get-FreeDriveLetter {
    $used = (Get-PSDrive -PSProvider FileSystem).Name
    foreach ($c in @('R','S','T','U','V','W','X','Y','Z')) {
        if ($used -notcontains $c) { return $c }
    }
    throw "No free drive letter available"
}

function New-MountedVhdx {
    param([string]$VhdxPath, [int]$SizeMb, [string]$DiskpartFs, [string]$Label)
    $letter = Get-FreeDriveLetter
    $AttachedVhds.Add($VhdxPath)
    Invoke-Diskpart @(
        "create vdisk file=`"$VhdxPath`" maximum=$SizeMb type=fixed",
        "select vdisk file=`"$VhdxPath`"",
        "attach vdisk",
        "create partition primary",
        "format fs=$DiskpartFs label=$Label quick",
        "assign letter=$letter"
    ) | Out-Null
    return $letter
}

function Invoke-ScanRecoverVerify {
    param(
        [string]$Label,
        [string]$ImagePath,
        [string]$ScanMode,
        [string]$ManifestPath,
        [string]$VerifyMode,
        [double]$MinMbS,
        [double]$MinLivePct,
        [double]$MinDelPct,
        [double]$MinSentPct
    )

    $slug = ($Label + "-" + $ScanMode) -replace '[^A-Za-z0-9._-]', '_'
    $sessDir = Join-Path $Work "sessions"
    $sess = Join-Path $sessDir "$slug.bibscan"
    $scanJson = Join-Path $sessDir "$slug.scan.json"
    $outAll = Join-Path $Work "recovered\$slug-all"
    $outDel = Join-Path $Work "recovered\$slug-del"
    New-Item -ItemType Directory -Force -Path $sessDir, $outAll, $outDel | Out-Null

    Write-Host "  -> [$Label] bib scan -m $ScanMode (scale=$Scale)"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $jsonOut = & $Bib scan -m $ScanMode -s $sess --new --json $ImagePath
    $scanRc = $LASTEXITCODE
    $sw.Stop()
    if ($scanRc -ne 0) {
        throw "bib scan -m $ScanMode failed on $Label (exit $scanRc)"
    }
    Set-Content -Path $scanJson -Value ($jsonOut -join "`n") -Encoding UTF8
    $wall = [Math]::Max(0.001, $sw.Elapsed.TotalSeconds)

    $recDirs = @()
    if ($VerifyMode -eq "carved-only" -or $VerifyMode -eq "deleted-only") {
        & $Bib recover $sess --deleted-only --full-paths --allow-same-device -o $outDel | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3) {
            throw "bib recover --deleted-only failed on $Label (exit $LASTEXITCODE)"
        }
        $recDirs = @($outDel)
    } elseif ($VerifyMode -eq "live-only") {
        & $Bib recover $sess --full-paths --allow-same-device -o $outAll | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3) {
            throw "bib recover failed on $Label (exit $LASTEXITCODE)"
        }
        $recDirs = @($outAll)
    } else {
        & $Bib recover $sess --full-paths --allow-same-device -o $outAll | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3) {
            throw "bib recover (all) failed on $Label (exit $LASTEXITCODE)"
        }
        & $Bib recover $sess --deleted-only --full-paths --allow-same-device -o $outDel | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3) {
            throw "bib recover (deleted-only) failed on $Label (exit $LASTEXITCODE)"
        }
        $recDirs = @($outAll, $outDel)
    }

    $pyArgs = @(
        $Gen,
        "--verify-recovery"
    ) + $recDirs + @(
        "--manifest", $ManifestPath,
        "--mode", $VerifyMode,
        "--scenario", $Label,
        "--image-path", $ImagePath,
        "--scan-mode", $ScanMode,
        "--wall-secs", $wall.ToString("F4", [System.Globalization.CultureInfo]::InvariantCulture),
        "--scan-json", $scanJson,
        "--min-mb-s", $MinMbS.ToString("F2", [System.Globalization.CultureInfo]::InvariantCulture),
        "--min-live-pct", $MinLivePct.ToString("F2", [System.Globalization.CultureInfo]::InvariantCulture),
        "--min-deleted-pct", $MinDelPct.ToString("F2", [System.Globalization.CultureInfo]::InvariantCulture),
        "--min-sentinel-pct", $MinSentPct.ToString("F2", [System.Globalization.CultureInfo]::InvariantCulture)
    )
    & python @pyArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Verification failed for $Label ($ScanMode)"
    }

    Remove-Item -Recurse -Force $outAll, $outDel -ErrorAction SilentlyContinue
}

function Test-ScanResume {
    param([string]$Label, [string]$ImagePath, [string]$ManifestPath)
    $sessDir = Join-Path $Work "sessions"
    $sess = Join-Path $sessDir "resume-$Label.bibscan"
    $scanJson = Join-Path $sessDir "resume-$Label.scan.json"
    $outDir = Join-Path $Work "recovered\resume-$Label"
    New-Item -ItemType Directory -Force -Path $sessDir, $outDir | Out-Null

    Write-Host "  -> [$Label] Testing mid-scan stop + session resume"
    $proc = Start-Process -FilePath $Bib -ArgumentList @("scan", "-m", "full", "-s", $sess, "--new", $ImagePath) -PassThru -NoNewWindow
    Start-Sleep -Milliseconds 600
    if (-not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        $proc.WaitForExit(5000) | Out-Null
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $jsonOut = & $Bib scan -m full -s $sess --json $ImagePath
    $scanRc = $LASTEXITCODE
    $sw.Stop()
    if ($scanRc -ne 0) {
        throw "Resumed bib scan failed on $Label (exit $scanRc)"
    }
    Set-Content -Path $scanJson -Value ($jsonOut -join "`n") -Encoding UTF8
    $wall = [Math]::Max(0.001, $sw.Elapsed.TotalSeconds)

    & $Bib recover $sess --full-paths --allow-same-device -o $outDir | Out-Null
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3) {
        throw "bib recover after resume failed on $Label (exit $LASTEXITCODE)"
    }

    & python $Gen `
        --verify-recovery $outDir `
        --manifest $ManifestPath `
        --mode live-only `
        --scenario "$Label-resume" `
        --image-path $ImagePath `
        --scan-mode "full(resume)" `
        --wall-secs $wall.ToString("F4", [System.Globalization.CultureInfo]::InvariantCulture) `
        --scan-json $scanJson `
        --min-mb-s 10.0 `
        --min-live-pct 95.0 `
        --min-sentinel-pct 0.0
    if ($LASTEXITCODE -ne 0) {
        throw "Resume verification failed for $Label"
    }

    Remove-Item -Recurse -Force $outDir -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# Scenario 1: windows-ntfs-fragmented (2 GB / 4 GB NTFS VHDX + resident + compressed + resume)
# ---------------------------------------------------------------------------
function Invoke-NtfsFragmented {
    $sizeMb = if ($Scale -eq "extreme") { 4096 } else { 2048 }
    $count = if ($Scale -eq "extreme") { 20000 } else { 8000 }
    $largeMb = if ($Scale -eq "extreme") { 100 } else { 48 }

    Write-Host ""
    Write-Host "================================================================"
    Write-Host "==> [windows-ntfs-fragmented] NTFS $sizeMb MB VHDX ($count files, resident + compressed)"
    Write-Host "================================================================"

    $imgDir = Join-Path $Work "images"
    $manDir = Join-Path $Work "manifests"
    New-Item -ItemType Directory -Force -Path $imgDir, $manDir | Out-Null
    $vhdx = Join-Path $imgDir "ntfs-frag.vhdx"
    $manifest = Join-Path $manDir "ntfs-frag.json"

    $letter = New-MountedVhdx -VhdxPath $vhdx -SizeMb $sizeMb -DiskpartFs "ntfs" -Label "BIB_NTFS_STR"
    $root = "${letter}:\"

    & python $Gen `
        --target $root `
        --profile mixed-fragmented `
        --count $count `
        --rounds 4 `
        --large-mb $largeMb `
        --windows-resident-and-compressed `
        --between-rounds-cmd "pwsh -NoProfile -Command `"Write-VolumeCache -DriveLetter $letter`"" `
        --out-manifest $manifest
    if ($LASTEXITCODE -ne 0) { throw "stress_gen.py failed for windows-ntfs-fragmented" }

    Write-VolumeCache -DriveLetter $letter
    Detach-VhdSafe $vhdx
    Start-Sleep -Milliseconds 500

    & $Bib inspect $vhdx | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "bib inspect failed on $vhdx" }

    Invoke-ScanRecoverVerify -Label "win-ntfs-frag" -ImagePath $vhdx -ScanMode "fast" -ManifestPath $manifest `
        -VerifyMode "live-only" -MinMbS 20.0 -MinLivePct 95.0 -MinDelPct 0.0 -MinSentPct 0.0
    Invoke-ScanRecoverVerify -Label "win-ntfs-frag" -ImagePath $vhdx -ScanMode "deep" -ManifestPath $manifest `
        -VerifyMode "live-and-deleted" -MinMbS 20.0 -MinLivePct 95.0 -MinDelPct 20.0 -MinSentPct 60.0
    Test-ScanResume -Label "win-ntfs-frag" -ImagePath $vhdx -ManifestPath $manifest

    Remove-Item -Force $vhdx -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# Scenario 2: windows-ntfs-quickformat-carve (1.5 GB / 3 GB NTFS VHDX -> Format-Volume -Quick -> Carve)
# ---------------------------------------------------------------------------
function Invoke-NtfsQuickFormatCarve {
    $sizeMb = if ($Scale -eq "extreme") { 3072 } else { 1536 }
    $count = if ($Scale -eq "extreme") { 8000 } else { 3000 }

    Write-Host ""
    Write-Host "================================================================"
    Write-Host "==> [windows-ntfs-quickformat-carve] NTFS $sizeMb MB VHDX ($count files -> Quick Format -> Carve)"
    Write-Host "================================================================"

    $imgDir = Join-Path $Work "images"
    $manDir = Join-Path $Work "manifests"
    New-Item -ItemType Directory -Force -Path $imgDir, $manDir | Out-Null
    $vhdx = Join-Path $imgDir "ntfs-qf.vhdx"
    $manifest = Join-Path $manDir "ntfs-qf.json"

    $letter = New-MountedVhdx -VhdxPath $vhdx -SizeMb $sizeMb -DiskpartFs "ntfs" -Label "BIB_NTFS_OLD"
    $root = "${letter}:\"

    & python $Gen `
        --target $root `
        --profile mixed-fragmented `
        --count $count `
        --rounds 2 `
        --large-mb 16 `
        --sentinel-count 8 `
        --no-delete `
        --out-manifest $manifest
    if ($LASTEXITCODE -ne 0) { throw "stress_gen.py failed for windows-ntfs-quickformat-carve" }

    # Flush Windows Cache Manager fully to VHDX, then quick-format the volume
    Write-VolumeCache -DriveLetter $letter
    Detach-VhdSafe $vhdx
    Start-Sleep -Milliseconds 300

    $letter2 = Get-FreeDriveLetter
    Invoke-Diskpart @(
        "select vdisk file=`"$vhdx`"",
        "attach vdisk",
        "select partition 1",
        "assign letter=$letter2"
    ) | Out-Null
    Format-Volume -DriveLetter $letter2 -FileSystem NTFS -NewFileSystemLabel "BIB_REFORMATTED" -Confirm:$false | Out-Null
    Write-VolumeCache -DriveLetter $letter2
    Detach-VhdSafe $vhdx
    Start-Sleep -Milliseconds 500

    Invoke-ScanRecoverVerify -Label "win-ntfs-qf-carve" -ImagePath $vhdx -ScanMode "full" -ManifestPath $manifest `
        -VerifyMode "carved-only" -MinMbS 10.0 -MinLivePct 0.0 -MinDelPct 0.0 -MinSentPct 70.0

    Remove-Item -Force $vhdx -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# Scenario 3: windows-exfat-fat32 (1.5 GB exFAT VHDX + 1 GB FAT32 VHDX + QF carve)
# ---------------------------------------------------------------------------
function Invoke-ExfatFat32 {
    $exfatMb = if ($Scale -eq "extreme") { 3072 } else { 1536 }
    $fatMb = if ($Scale -eq "extreme") { 2048 } else { 1024 }
    $count = if ($Scale -eq "extreme") { 8000 } else { 4000 }

    Write-Host ""
    Write-Host "================================================================"
    Write-Host "==> [windows-exfat-fat32] exFAT $exfatMb MB + FAT32 $fatMb MB VHDX ($count files each)"
    Write-Host "================================================================"

    $imgDir = Join-Path $Work "images"
    $manDir = Join-Path $Work "manifests"
    New-Item -ItemType Directory -Force -Path $imgDir, $manDir | Out-Null

    foreach ($spec in @(
        @{ Name = "exFAT"; Fs = "exfat"; SizeMb = $exfatMb; Label = "BIB_EXFAT" },
        @{ Name = "FAT32"; Fs = "fat32"; SizeMb = $fatMb;   Label = "BIB_FAT32" }
    )) {
        $tag = $spec.Name.ToLowerInvariant()
        # Use fixed VHD (v1) here so vhdmp.sys never advertises SCSI UNMAP/TRIM to Windows'
        # exFAT/FAT32 quick-format utility (keeping old data intact for carving, and exercising
        # BringItBack's native VHD reader alongside VHDX in the NTFS scenarios).
        $vhdx = Join-Path $imgDir "$tag.vhd"
        $manifest = Join-Path $manDir "$tag.json"

        $letter = New-MountedVhdx -VhdxPath $vhdx -SizeMb $spec.SizeMb -DiskpartFs $spec.Fs -Label $spec.Label
        $root = "${letter}:\"

        & python $Gen `
            --target $root `
            --profile mixed-fragmented `
            --count $count `
            --rounds 4 `
            --large-mb 24 `
            --between-rounds-cmd "pwsh -NoProfile -Command `"Write-VolumeCache -DriveLetter $letter`"" `
            --out-manifest $manifest
        if ($LASTEXITCODE -ne 0) { throw "stress_gen.py failed for $($spec.Name)" }

        Write-VolumeCache -DriveLetter $letter
        Detach-VhdSafe $vhdx
        Start-Sleep -Milliseconds 500

        & $Bib inspect $vhdx | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "bib inspect failed on $($spec.Name)" }

        Invoke-ScanRecoverVerify -Label "win-$tag" -ImagePath $vhdx -ScanMode "fast" -ManifestPath $manifest `
            -VerifyMode "live-only" -MinMbS 20.0 -MinLivePct 95.0 -MinDelPct 0.0 -MinSentPct 0.0
        Invoke-ScanRecoverVerify -Label "win-$tag" -ImagePath $vhdx -ScanMode "deep" -ManifestPath $manifest `
            -VerifyMode "live-and-deleted" -MinMbS 20.0 -MinLivePct 95.0 -MinDelPct 20.0 -MinSentPct 60.0

        # Quick-format and verify raw signature carving
        $letter2 = Get-FreeDriveLetter
        Invoke-Diskpart @(
            "select vdisk file=`"$vhdx`"",
            "attach vdisk",
            "select partition 1",
            "format fs=$($spec.Fs) label=BIB_QF quick",
            "assign letter=$letter2"
        ) | Out-Null
        Write-VolumeCache -DriveLetter $letter2
        Detach-VhdSafe $vhdx
        Start-Sleep -Milliseconds 500

        Invoke-ScanRecoverVerify -Label "win-$tag-qf-carve" -ImagePath $vhdx -ScanMode "full" -ManifestPath $manifest `
            -VerifyMode "carved-only" -MinMbS 10.0 -MinLivePct 0.0 -MinDelPct 0.0 -MinSentPct 70.0

        Remove-Item -Force $vhdx -ErrorAction SilentlyContinue
    }
}

try {
    switch ($Scenario) {
        "windows-ntfs-fragmented"        { Invoke-NtfsFragmented }
        "windows-ntfs-quickformat-carve" { Invoke-NtfsQuickFormatCarve }
        "windows-exfat-fat32"            { Invoke-ExfatFat32 }
        "all" {
            Invoke-NtfsFragmented
            Invoke-NtfsQuickFormatCarve
            Invoke-ExfatFat32
        }
    }
    Write-Host ""
    Write-Host "WINDOWS STRESS SCENARIO '$Scenario' (scale=$Scale) PASSED!"
} finally {
    foreach ($v in $AttachedVhds) {
        Detach-VhdSafe $v
    }
    Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue
    $global:LASTEXITCODE = 0
}
