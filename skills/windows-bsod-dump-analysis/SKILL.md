---
name: windows-bsod-dump-analysis
description: Analyze Microsoft Windows blue screen crash dump files (.dmp, minidump, MEMORY.DMP) that the user has placed in the current project/workspace or explicitly specified by path. Use the bundled portable BlueScreenView asset for self-contained offline triage, and optionally use WinDbg/CDB/KD when available for deeper symbol-backed analysis. Use when asked to triage BSODs, identify evidence-backed probable root cause, distinguish driver/software conflicts from memory, storage, GPU, CPU, firmware, overclocking, or other hardware faults, and produce a report with confidence and remediation steps.
---

# Windows BSOD Dump Analysis

## Core Rule

Never treat `!analyze -v`, BlueScreenView `Caused By Driver`, or any single automated bucket as final proof. Use it as a lead, then confirm with bugcheck semantics, stack context, loaded module metadata, repeated dumps, and hardware signals. If the evidence is incomplete, state the confidence level and the missing evidence.

Do not modify the original `.dmp` file. Work on copies or read-only inputs when possible.

Only analyze dumps the user intentionally provides. Do not scan `C:\Windows\Minidump`, `C:\Windows\MEMORY.DMP`, user profiles, drives, or network shares unless the user explicitly asks. If the user says they put a dump in the project but does not name it, list `.dmp`, `.mdmp`, or `.cab` files only inside the current workspace and ask which one to analyze if there is more than one.

## Workflow

1. Establish scope.
   - Record the user-provided dump path, dump type, file size, timestamp, Windows version, machine model, recent driver/software/hardware changes, and whether artifacts were collected on the crashed machine.
   - If multiple dumps exist, analyze at least two before blaming a component unless one dump has direct verifier, WHEA, or stack evidence.

2. Run self-contained analysis first.
   - Use the bundled portable BlueScreenView ZIP and the self-contained wrapper:

```powershell
python <skill>\scripts\analyze_bsod_contained.py --dump <dump.dmp> --output <analysis-dir>
```

   - This mode uses Python standard library plus the bundled ZIP. It requires no WinDbg install and no internet.
   - The bundled BlueScreenView executable requests administrator privileges. Run the agent or terminal as Administrator for this path.
   - Treat this as triage-grade evidence. It can often identify a likely driver, but it cannot run kernel debugger extensions, load public symbols, or decode WHEA/IRP/pool state like WinDbg.

3. Generate debugger and host artifacts.
   - If WinDbg/CDB/KD already exists or the user has placed a portable Debugging Tools directory in the project, use `scripts/collect-bsod-evidence.ps1` for deeper analysis:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File <skill>/scripts/collect-bsod-evidence.ps1 -DumpPath <dump.dmp> -OutputDirectory <analysis-dir>
```

   - If the script cannot run, manually use CDB/KD/WinDbg with Microsoft symbols:

```powershell
cdb.exe -z <dump.dmp> -y "srv*C:\Symbols*https://msdl.microsoft.com/download/symbols" -c ".reload /f; !analyze -v; .bugcheck; kv; kp; r; !thread; !process 0 1; lmtn; q"
```

   - If Windows Debugging Tools are missing, continue with the self-contained report and clearly mark any conclusion as low/medium confidence unless corroborated by multiple dumps or host evidence.

4. Check analysis quality before diagnosis.
   - Confirm symbols loaded well enough for kernel and suspect modules.
   - Note warnings such as wrong symbols, unloaded module gaps, corrupt dump, paged-out data, missing private symbols, or minidump limitations.
   - Treat local host inventory as supporting evidence only when it was collected on the crashed machine.

5. Diagnose from strongest evidence to weakest.
   - Read bugcheck code and parameters first. Map them to the failure class.
   - Inspect `FAULTING_THREAD`, `PROCESS_NAME`, trap/context records, and stack frames with `kv`, `kp`, `.trap`, `.cxr`, `r`, and `ln`.
   - Inspect suspect modules with `lmvm <module>` and loaded drivers with `lmtn`.
   - Check blackbox data (`!blackboxbsd`, `!blackboxpnp`, `!blackboxntfs`, `!blackboxwinlogon`) for boot, storage, PnP, and session clues.
   - Correlate with System events, driver versions, recent updates, storage/ACPI/WHEA events, and repeated crash patterns.

6. Attribute responsibility carefully.
   - High confidence: driver verifier names a driver; stack shows a third-party driver executing at the fault; WHEA records identify a hardware bank/component; repeated dumps converge on the same module/path; storage/GPU/network failures align with device events.
   - Medium confidence: a third-party driver is adjacent to the failing stack and class of bugcheck, but the direct instruction is in Windows code; event logs or recent changes support it.
   - Low confidence: only `ntoskrnl.exe`, `hal.dll`, `win32k*.sys`, `dxgkrnl.sys`, or a user process name appears without corroboration.

7. Produce the report.
   - Lead with the most likely root cause and confidence.
   - Separate direct evidence from inference.
   - Name the implicated program, driver, device, or hardware class only when supported.
   - Include practical remediation steps and validation steps.
   - If evidence cannot identify one cause, provide ranked hypotheses and the additional data needed.

## Root Cause Categories

- Driver/software conflict: third-party `.sys` driver in faulting stack, filter driver around storage/network/AV/VPN/virtualization paths, Driver Verifier bugchecks, recent driver install, unsigned/obsolete driver.
- Memory corruption: random processes, changing bugchecks, pool/PTE/list corruption, verifier-special-pool hits, `MEMORY_MANAGEMENT`, `PFN_LIST_CORRUPT`, or `PAGE_FAULT_IN_NONPAGED_AREA` without a stable driver.
- CPU/firmware/overclocking: WHEA `0x124`, `0x9C`, `CLOCK_WATCHDOG_TIMEOUT`, microcode/BIOS/thermal/voltage clues.
- GPU/display: `VIDEO_TDR_FAILURE`, `VIDEO_SCHEDULER_INTERNAL_ERROR`, display miniport stack, GPU driver resets, power/thermal symptoms.
- Storage/filesystem: `KERNEL_DATA_INPAGE_ERROR`, `CRITICAL_OBJECT_TERMINATION`, NTFS/volmgr/storport/disk events, controller or filter drivers.
- Power/ACPI/device state: `DRIVER_POWER_STATE_FAILURE`, PnP blackbox entries, sleep/resume timing, ACPI or device stack evidence.

## References

Load only the reference needed for the current task:

- `scripts/analyze_bsod_contained.py`: default self-contained analysis using the bundled BlueScreenView ZIP and Python standard library.
- `assets/bluescreenview/bluescreenview-x64.zip`: unmodified NirSoft BlueScreenView v1.55 x64 portable package. License permits free redistribution if all files are included without modification.
- `references/windbg-triage.md`: optional command guide when WinDbg/CDB/KD already exists.
- `references/fallback-tools.md`: limits and interpretation rules for non-WinDbg analysis.
- `references/root-cause-rubric.md`: evidence hierarchy and attribution rules.
- `references/report-template.md`: concise final report structure.

## Failure Modes To Avoid

- Do not blame `ntoskrnl.exe`, `hal.dll`, `win32kfull.sys`, `dxgkrnl.sys`, or `tcpip.sys` solely because they appear in the crash bucket.
- Do not infer a hardware fault from one minidump unless WHEA, memory diagnostics, SMART, thermal, or repeated random corruption supports it.
- Do not infer a program conflict from `PROCESS_NAME` alone. The process may be the victim.
- Do not mix driver inventory from a different machine with the crashed machine.
- Do not upload `.dmp` files to online analyzers unless the user explicitly approves. Crash dumps can contain private memory, paths, usernames, process data, and sometimes secrets.
- Do not commit `.dmp` files, symbol caches, or Microsoft debugger binaries into the user's Git repository unless they explicitly ask and licensing/storage implications are understood.
- Do not hide uncertainty. A good BSOD report is allowed to say "probable" with explicit next evidence.
