param(
    [Parameter(Mandatory = $true)]
    [string]$DumpPath,

    [string]$OutputDirectory,

    [switch]$KeepRuntime
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$ExpectedBlueScreenViewZipSha256 = "DF57D4C9418DD2771035F2F7B70952CAEB20D2269AF683A0AB0665125C821479"

function Resolve-ExistingFile {
    param([string]$Path)
    $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    if ($resolved.Count -ne 1) {
        throw "Expected one path, found $($resolved.Count): $Path"
    }
    $item = Get-Item -LiteralPath $resolved.Path -ErrorAction Stop
    if ($item.PSIsContainer) {
        throw "Path is a directory, expected dump file: $($item.FullName)"
    }
    return $item.FullName
}

function Get-BugcheckClass {
    param([string]$Code)
    if (-not $Code) {
        return "Unknown"
    }

    $normalized = $Code.Trim().ToLowerInvariant()
    if ($normalized -match "^0x") {
        $value = [Convert]::ToInt64($normalized.Substring(2), 16)
    }
    else {
        $value = [Convert]::ToInt64($normalized, 16)
    }

    switch ($value) {
        0x0000000a { return "Driver or memory access at invalid IRQL" }
        0x000000d1 { return "Driver touched invalid memory at high IRQL" }
        0x00000050 { return "Invalid nonpaged memory reference; driver or memory corruption" }
        0x0000001a { return "Memory manager detected corruption" }
        0x0000004e { return "PFN list corruption; memory or driver corruption" }
        0x00000109 { return "Kernel structure corruption" }
        0x00000124 { return "WHEA hardware error path" }
        0x0000009c { return "Machine check hardware error path" }
        0x00000101 { return "CPU watchdog timeout" }
        0x00000116 { return "GPU/display TDR failure" }
        0x00000117 { return "GPU/display TDR timeout" }
        0x00000133 { return "DPC watchdog timeout; storage/network/USB/GPU driver possible" }
        0x0000009f { return "Driver power state failure" }
        0x0000007a { return "Kernel data inpage; storage or memory path" }
        0x000000f4 { return "Critical object termination; often storage path" }
        0x000000ef { return "Critical process died; storage or system corruption possible" }
        0x00000139 { return "Kernel security check failure; corruption path" }
        0x000000c2 { return "Bad pool caller; driver memory misuse" }
        0x000000c4 { return "Driver Verifier detected violation" }
        0x000000c5 { return "Driver corrupted pool" }
        0x000000c6 { return "Driver modified freed pool" }
        0x000000d6 { return "Driver accessed memory beyond allocation" }
        default { return "Unmapped bugcheck class; use code-specific references" }
    }
}

function Get-DriverConfidence {
    param([string]$Driver)

    if (-not $Driver) {
        return "Low"
    }

    $weakModules = @(
        "ntoskrnl.exe",
        "hal.dll",
        "win32k.sys",
        "win32kbase.sys",
        "win32kfull.sys",
        "dxgkrnl.sys",
        "tcpip.sys",
        "fltmgr.sys",
        "ndis.sys",
        "storport.sys",
        "ntfs.sys"
    )

    if ($weakModules -contains $Driver.ToLowerInvariant()) {
        return "Low"
    }

    return "Medium"
}

function Convert-Value {
    param(
        [object]$Row,
        [string]$Name
    )
    if ($Row.PSObject.Properties.Name -contains $Name) {
        return [string]$Row.$Name
    }
    return ""
}

$resolvedDump = Resolve-ExistingFile -Path $DumpPath
$dumpItem = Get-Item -LiteralPath $resolvedDump

$skillRoot = Split-Path -Parent $PSScriptRoot
$blueScreenViewZip = Join-Path $skillRoot "assets\bluescreenview\bluescreenview-x64.zip"
if (-not (Test-Path -LiteralPath $blueScreenViewZip)) {
    throw "Bundled BlueScreenView ZIP is missing: $blueScreenViewZip"
}

$zipHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $blueScreenViewZip).Hash.ToUpperInvariant()
if ($zipHash -ne $ExpectedBlueScreenViewZipSha256) {
    throw "Bundled BlueScreenView ZIP hash mismatch. Expected $ExpectedBlueScreenViewZipSha256, got $zipHash."
}

if (-not $OutputDirectory) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $safeName = [System.IO.Path]::GetFileNameWithoutExtension($dumpItem.Name)
    $OutputDirectory = Join-Path $dumpItem.DirectoryName "$safeName-contained-bsod-analysis-$stamp"
}

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$resolvedOutput = (Resolve-Path -LiteralPath $OutputDirectory).Path

$runtimeDir = Join-Path $resolvedOutput "_runtime\bluescreenview"
New-Item -ItemType Directory -Path $runtimeDir -Force | Out-Null
Expand-Archive -LiteralPath $blueScreenViewZip -DestinationPath $runtimeDir -Force

$blueScreenViewExe = Join-Path $runtimeDir "BlueScreenView.exe"
if (-not (Test-Path -LiteralPath $blueScreenViewExe)) {
    throw "BlueScreenView.exe was not found after extracting bundled ZIP."
}

$csvPath = Join-Path $resolvedOutput "bluescreenview.csv"
$textPath = Join-Path $resolvedOutput "bluescreenview.txt"
$htmlPath = Join-Path $resolvedOutput "bluescreenview.html"
$manifestPath = Join-Path $resolvedOutput "manifest.json"
$reportPath = Join-Path $resolvedOutput "triage-report.md"

& $blueScreenViewExe /LoadFrom 3 /SingleDumpFile $resolvedDump /scomma $csvPath | Out-Null
$csvExitCode = $LASTEXITCODE
& $blueScreenViewExe /LoadFrom 3 /SingleDumpFile $resolvedDump /stext $textPath | Out-Null
$textExitCode = $LASTEXITCODE
& $blueScreenViewExe /LoadFrom 3 /SingleDumpFile $resolvedDump /shtml $htmlPath | Out-Null
$htmlExitCode = $LASTEXITCODE

$rows = @()
if (Test-Path -LiteralPath $csvPath) {
    $rows = @(Import-Csv -LiteralPath $csvPath)
}

$dumpHash = Get-FileHash -LiteralPath $resolvedDump -Algorithm SHA256

$report = New-Object System.Collections.Generic.List[string]
$report.Add("# Self-Contained BSOD Triage")
$report.Add("")
$report.Add("Analysis engine: bundled NirSoft BlueScreenView v1.55 x64.")
$report.Add("Scope: offline triage only. This does not load Microsoft symbols or run WinDbg kernel extensions.")
$report.Add("")

if ($rows.Count -eq 0) {
    $report.Add("## Conclusion")
    $report.Add("")
    $report.Add("BlueScreenView did not produce a crash row for this dump. The dump may be unsupported, empty, corrupt, or not a minidump-style BSOD file.")
    $report.Add("")
}
else {
    $row = $rows[0]
    $bugcheckString = Convert-Value -Row $row -Name "Bug Check String"
    $bugcheckCode = Convert-Value -Row $row -Name "Bug Check Code"
    $causedByDriver = Convert-Value -Row $row -Name "Caused By Driver"
    $causedByAddress = Convert-Value -Row $row -Name "Caused By Address"
    $crashAddress = Convert-Value -Row $row -Name "Crash Address"
    $company = Convert-Value -Row $row -Name "Company"
    $fileDescription = Convert-Value -Row $row -Name "File Description"
    $productName = Convert-Value -Row $row -Name "Product Name"
    $fileVersion = Convert-Value -Row $row -Name "File Version"
    $confidence = Get-DriverConfidence -Driver $causedByDriver
    $class = Get-BugcheckClass -Code $bugcheckCode

    $report.Add("## Conclusion")
    $report.Add("")
    if ($causedByDriver) {
        $report.Add(('Most likely lead: `{0}`' -f $causedByDriver))
    }
    else {
        $report.Add("Most likely lead: not identified by BlueScreenView")
    }
    $report.Add("Confidence: $confidence")
    $report.Add("")
    $report.Add("This is a probable lead from stack/module heuristics, not a final WinDbg-backed root cause.")
    $report.Add("")
    $report.Add("## Key Evidence")
    $report.Add("")
    $report.Add(('- Dump file: `{0}`' -f $dumpItem.Name))
    $report.Add(('- Bugcheck: `{0} {1}`' -f $bugcheckCode, $bugcheckString))
    $report.Add("- Bugcheck class: $class")
    $report.Add(('- Caused by driver: `{0}`' -f $causedByDriver))
    $report.Add(('- Caused by address: `{0}`' -f $causedByAddress))
    $report.Add(('- Crash address: `{0}`' -f $crashAddress))
    $report.Add("- Driver metadata: $fileDescription; $productName; $company; $fileVersion")
    $report.Add("")
    $report.Add("## Recommended Actions")
    $report.Add("")
    if ($confidence -eq "Medium") {
        $report.Add(('1. Map `{0}` to the installed software or hardware vendor, then update, roll back, or temporarily remove that driver/software.' -f $causedByDriver))
        $report.Add("2. Check whether other dumps implicate the same driver before making a permanent hardware conclusion.")
        $report.Add("3. If crashes continue, run WinDbg/CDB/KD analysis or provide multiple dumps for correlation.")
    }
    else {
        $report.Add("1. Do not blame the named Windows module alone; collect another dump or run a WinDbg/CDB/KD pass if possible.")
        $report.Add("2. Check recent driver, BIOS, GPU, storage, antivirus, VPN, virtualization, or overclocking changes.")
        $report.Add("3. If bugchecks vary randomly, test memory/overclocking stability before replacing hardware.")
    }
    $report.Add("")
}

$report.Add("## Artifacts")
$report.Add("")
$report.Add(('- CSV: `{0}`' -f $csvPath))
$report.Add(('- Text: `{0}`' -f $textPath))
$report.Add(('- HTML: `{0}`' -f $htmlPath))
$report.Add(('- Dump SHA256: `{0}`' -f $dumpHash.Hash))
$report.Add("")
$report.Add("## Limitations")
$report.Add("")
$report.Add("- BlueScreenView's driver attribution is not 100% accurate.")
$report.Add("- This mode cannot decode WHEA records, IRPs, verifier state, pool corruption details, or private symbols.")
$report.Add("- Treat single-dump conclusions as provisional unless the same driver or hardware class repeats.")

$report | Out-File -LiteralPath $reportPath -Encoding UTF8

$manifest = [ordered]@{
    dump_path = $resolvedDump
    dump_name = $dumpItem.Name
    dump_size_bytes = $dumpItem.Length
    dump_sha256 = $dumpHash.Hash
    output_directory = $resolvedOutput
    bluescreenview_zip = $blueScreenViewZip
    bluescreenview_zip_sha256 = $zipHash
    bluescreenview_exe = $blueScreenViewExe
    bluescreenview_csv_exit_code = $csvExitCode
    bluescreenview_text_exit_code = $textExitCode
    bluescreenview_html_exit_code = $htmlExitCode
    bluescreenview_csv = $csvPath
    bluescreenview_text = $textPath
    bluescreenview_html = $htmlPath
    triage_report = $reportPath
    row_count = $rows.Count
    runtime_note = $(if ($KeepRuntime) { "Runtime files were intentionally kept." } else { "Runtime files were left in place to comply with no bulk-delete policy." })
    collected_at = (Get-Date).ToString("o")
}

$manifest | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $manifestPath -Encoding UTF8

Write-Host "Self-contained BSOD triage complete."
Write-Host "Output directory: $resolvedOutput"
Write-Host "Report: $reportPath"
Write-Host "Manifest: $manifestPath"
