param(
    [Parameter(Mandatory = $true)]
    [string]$DumpPath,

    [string]$OutputDirectory,

    [string]$DebuggerPath,

    [string]$BlueScreenViewPath,

    [string]$DumpChkPath,

    [string]$SymbolPath = "srv*C:\Symbols*https://msdl.microsoft.com/download/symbols",

    [switch]$SkipHostInventory
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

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

function Resolve-Debugger {
    param([string]$Requested)

    if ($Requested) {
        $resolved = Resolve-Path -LiteralPath $Requested -ErrorAction Stop
        return (Get-Item -LiteralPath $resolved.Path -ErrorAction Stop).FullName
    }

    foreach ($name in @("cdb.exe", "kd.exe")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source) {
            return $cmd.Source
        }
    }

    $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    $relativePaths = @(
        "tools\debuggers\x64\cdb.exe",
        "tools\debuggers\x86\cdb.exe",
        "tools\Debugging Tools for Windows (x64)\cdb.exe",
        "tools\Debugging Tools for Windows (x86)\cdb.exe",
        "debuggers\x64\cdb.exe",
        "debuggers\x86\cdb.exe",
        "Windows Kits\10\Debuggers\x64\cdb.exe",
        "Windows Kits\10\Debuggers\x86\cdb.exe",
        "Windows Kits\11\Debuggers\x64\cdb.exe",
        "Windows Kits\11\Debuggers\x86\cdb.exe",
        "tools\debuggers\x64\kd.exe",
        "tools\debuggers\x86\kd.exe",
        "tools\Debugging Tools for Windows (x64)\kd.exe",
        "tools\Debugging Tools for Windows (x86)\kd.exe",
        "debuggers\x64\kd.exe",
        "debuggers\x86\kd.exe",
        "Windows Kits\10\Debuggers\x64\kd.exe",
        "Windows Kits\10\Debuggers\x86\kd.exe",
        "Windows Kits\11\Debuggers\x64\kd.exe",
        "Windows Kits\11\Debuggers\x86\kd.exe"
    )

    $searchRoots = @((Get-Location).Path, $PSScriptRoot) + $roots

    foreach ($root in ($searchRoots | Where-Object { $_ } | Select-Object -Unique)) {
        foreach ($relative in $relativePaths) {
            $candidate = Join-Path $root $relative
            if (Test-Path -LiteralPath $candidate) {
                return $candidate
            }
        }
    }

    return $null
}

function Resolve-OptionalTool {
    param(
        [string]$Requested,
        [string[]]$Names,
        [string[]]$RelativePaths
    )

    if ($Requested) {
        $resolved = Resolve-Path -LiteralPath $Requested -ErrorAction Stop
        return (Get-Item -LiteralPath $resolved.Path -ErrorAction Stop).FullName
    }

    foreach ($name in $Names) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source) {
            return $cmd.Source
        }
    }

    $roots = @($PSScriptRoot, (Get-Location).Path, $env:ProgramFiles, ${env:ProgramFiles(x86)}) |
        Where-Object { $_ -and (Test-Path -LiteralPath $_) } |
        Select-Object -Unique

    foreach ($root in $roots) {
        foreach ($relative in $RelativePaths) {
            $candidate = Join-Path $root $relative
            if (Test-Path -LiteralPath $candidate) {
                return $candidate
            }
        }
    }

    return $null
}

function Write-Json {
    param(
        [object]$InputObject,
        [string]$Path,
        [int]$Depth = 5
    )
    $InputObject | ConvertTo-Json -Depth $Depth | Out-File -LiteralPath $Path -Encoding UTF8
}

$resolvedDump = Resolve-ExistingFile -Path $DumpPath
$dumpItem = Get-Item -LiteralPath $resolvedDump

if (-not $OutputDirectory) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $safeName = [System.IO.Path]::GetFileNameWithoutExtension($dumpItem.Name)
    $OutputDirectory = Join-Path $dumpItem.DirectoryName "$safeName-bsod-analysis-$stamp"
}

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$resolvedOutput = (Resolve-Path -LiteralPath $OutputDirectory).Path

$manifestPath = Join-Path $resolvedOutput "manifest.json"
$debuggerOutputPath = Join-Path $resolvedOutput "debugger-output.txt"
$debuggerStatusPath = Join-Path $resolvedOutput "debugger-status.txt"

$dumpHash = Get-FileHash -LiteralPath $resolvedDump -Algorithm SHA256

$manifest = [ordered]@{
    dump_path = $resolvedDump
    dump_name = $dumpItem.Name
    dump_size_bytes = $dumpItem.Length
    dump_last_write_time = $dumpItem.LastWriteTime.ToString("o")
    dump_sha256 = $dumpHash.Hash
    output_directory = $resolvedOutput
    collection_machine = $env:COMPUTERNAME
    collection_user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    collected_at = (Get-Date).ToString("o")
    symbol_path = $SymbolPath
}

$debugger = Resolve-Debugger -Requested $DebuggerPath
$manifest.debugger_path = $debugger

if ($debugger) {
    $commands = @(
        ".sympath $SymbolPath",
        ".reload /f",
        "vertarget",
        "!analyze -v",
        ".bugcheck",
        "kv",
        "kp",
        "r",
        "!thread",
        "!process 0 1",
        "!sysinfo machineid",
        "!sysinfo smbios",
        "!sysinfo cpuspeed",
        "!blackboxbsd",
        "!blackboxpnp",
        "!blackboxntfs",
        "!blackboxwinlogon",
        "lmtn",
        "q"
    ) -join "; "

    $debuggerArgs = @("-z", $resolvedDump, "-y", $SymbolPath, "-c", $commands)
    "Command: `"$debugger`" $($debuggerArgs -join ' ')" | Out-File -LiteralPath $debuggerStatusPath -Encoding UTF8

    try {
        $debuggerResult = & $debugger @debuggerArgs 2>&1
        $debuggerResult | Out-File -LiteralPath $debuggerOutputPath -Encoding UTF8
        "ExitCode: $LASTEXITCODE" | Out-File -LiteralPath $debuggerStatusPath -Encoding UTF8 -Append
        $manifest.debugger_exit_code = $LASTEXITCODE
        $manifest.debugger_output = $debuggerOutputPath
    }
    catch {
        "Debugger failed: $($_.Exception.Message)" | Out-File -LiteralPath $debuggerStatusPath -Encoding UTF8 -Append
        $manifest.debugger_error = $_.Exception.Message
    }
}
else {
    @"
Windows Debugging Tools were not found.

Install "Debugging Tools for Windows" from the Windows SDK, or provide -DebuggerPath pointing to cdb.exe or kd.exe.
Expected common locations:
- C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe
- C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe
"@ | Out-File -LiteralPath $debuggerStatusPath -Encoding UTF8
}

$dumpChk = Resolve-OptionalTool `
    -Requested $DumpChkPath `
    -Names @("dumpchk.exe") `
    -RelativePaths @(
        "dumpchk.exe",
        "Windows Kits\10\Debuggers\x64\dumpchk.exe",
        "Windows Kits\10\Debuggers\x86\dumpchk.exe"
    )
$manifest.dumpchk_path = $dumpChk

if ($dumpChk) {
    $dumpChkOutputPath = Join-Path $resolvedOutput "dumpchk-output.txt"
    try {
        $dumpChkResult = & $dumpChk -y $SymbolPath $resolvedDump 2>&1
        $dumpChkResult | Out-File -LiteralPath $dumpChkOutputPath -Encoding UTF8
        $manifest.dumpchk_output = $dumpChkOutputPath
    }
    catch {
        $manifest.dumpchk_error = $_.Exception.Message
        $_.Exception.Message | Out-File -LiteralPath (Join-Path $resolvedOutput "dumpchk-error.txt") -Encoding UTF8
    }
}

$blueScreenView = Resolve-OptionalTool `
    -Requested $BlueScreenViewPath `
    -Names @("BlueScreenView.exe") `
    -RelativePaths @(
        "BlueScreenView.exe",
        "tools\BlueScreenView.exe",
        "bin\BlueScreenView.exe"
    )
$manifest.bluescreenview_path = $blueScreenView

if ($blueScreenView) {
    $bsvCsvPath = Join-Path $resolvedOutput "bluescreenview.csv"
    $bsvTextPath = Join-Path $resolvedOutput "bluescreenview.txt"
    try {
        & $blueScreenView /LoadFrom 3 /SingleDumpFile $resolvedDump /scomma $bsvCsvPath | Out-Null
        & $blueScreenView /LoadFrom 3 /SingleDumpFile $resolvedDump /stext $bsvTextPath | Out-Null
        $manifest.bluescreenview_csv = $bsvCsvPath
        $manifest.bluescreenview_text = $bsvTextPath
        $manifest.bluescreenview_warning = "Use BlueScreenView output as triage only; confirm with debugger evidence when possible."
    }
    catch {
        $manifest.bluescreenview_error = $_.Exception.Message
        $_.Exception.Message | Out-File -LiteralPath (Join-Path $resolvedOutput "bluescreenview-error.txt") -Encoding UTF8
    }
}

if (-not $SkipHostInventory) {
    $inventoryDir = Join-Path $resolvedOutput "host-inventory"
    New-Item -ItemType Directory -Path $inventoryDir -Force | Out-Null

    try {
        Get-ComputerInfo | ConvertTo-Json -Depth 4 | Out-File -LiteralPath (Join-Path $inventoryDir "computer-info.json") -Encoding UTF8
    }
    catch {
        $_.Exception.Message | Out-File -LiteralPath (Join-Path $inventoryDir "computer-info.error.txt") -Encoding UTF8
    }

    try {
        Get-CimInstance Win32_PnPSignedDriver |
            Select-Object DeviceName, DeviceClass, Manufacturer, DriverProviderName, DriverVersion, DriverDate, InfName, IsSigned |
            Export-Csv -LiteralPath (Join-Path $inventoryDir "pnp-signed-drivers.csv") -NoTypeInformation -Encoding UTF8
    }
    catch {
        $_.Exception.Message | Out-File -LiteralPath (Join-Path $inventoryDir "pnp-signed-drivers.error.txt") -Encoding UTF8
    }

    try {
        driverquery.exe /v /fo csv | Out-File -LiteralPath (Join-Path $inventoryDir "driverquery-v.csv") -Encoding UTF8
    }
    catch {
        $_.Exception.Message | Out-File -LiteralPath (Join-Path $inventoryDir "driverquery-v.error.txt") -Encoding UTF8
    }

    try {
        Get-HotFix | Sort-Object InstalledOn -Descending |
            Export-Csv -LiteralPath (Join-Path $inventoryDir "hotfixes.csv") -NoTypeInformation -Encoding UTF8
    }
    catch {
        $_.Exception.Message | Out-File -LiteralPath (Join-Path $inventoryDir "hotfixes.error.txt") -Encoding UTF8
    }

    foreach ($className in @("Win32_BIOS", "Win32_BaseBoard", "Win32_Processor", "Win32_PhysicalMemory", "Win32_DiskDrive")) {
        try {
            Get-CimInstance $className |
                ConvertTo-Json -Depth 4 |
                Out-File -LiteralPath (Join-Path $inventoryDir "$className.json") -Encoding UTF8
        }
        catch {
            $_.Exception.Message | Out-File -LiteralPath (Join-Path $inventoryDir "$className.error.txt") -Encoding UTF8
        }
    }

    try {
        $systemQuery = "*[System[(EventID=41 or EventID=1001 or EventID=6008 or EventID=17 or EventID=18 or EventID=19 or EventID=37 or EventID=51 or EventID=55 or EventID=129 or EventID=153 or EventID=219 or EventID=4101)]]"
        wevtutil.exe qe System "/q:$systemQuery" /f:text /c:150 /rd:true |
            Out-File -LiteralPath (Join-Path $inventoryDir "system-events-recent.txt") -Encoding UTF8
    }
    catch {
        $_.Exception.Message | Out-File -LiteralPath (Join-Path $inventoryDir "system-events-recent.error.txt") -Encoding UTF8
    }

    $manifest.host_inventory = $inventoryDir
    $manifest.host_inventory_warning = "Use this inventory only if collected on the crashed machine."
}

Write-Json -InputObject $manifest -Path $manifestPath -Depth 6

Write-Host "BSOD evidence collection complete."
Write-Host "Output directory: $resolvedOutput"
Write-Host "Manifest: $manifestPath"
Write-Host "Debugger status: $debuggerStatusPath"
if (Test-Path -LiteralPath $debuggerOutputPath) {
    Write-Host "Debugger output: $debuggerOutputPath"
}
