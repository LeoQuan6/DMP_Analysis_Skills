---
name: windows-bsod-dump-analysis
description: Analyze Microsoft Windows blue screen crash dump files (.dmp, minidump, MEMORY.DMP) that the user has placed in the current project/workspace or explicitly specified by path. Use WinDbg/CDB/KD when available, or accept exported reports from BlueScreenView, WhoCrashed, OSR Online, DumpChk, Visual Studio, or other dump tools when Debugging Tools for Windows are unavailable. Use when asked to triage BSODs, identify evidence-backed root cause, distinguish driver or software conflicts from memory, storage, GPU, CPU, firmware, overclocking, or other hardware faults, and produce a report with confidence and remediation steps.
---

# Windows BSOD Dump Analysis

## Core Rule

Never treat `!analyze -v` or `Probably caused by` as final proof. Use it as a lead, then confirm with bugcheck semantics, stack context, loaded module metadata, blackbox logs, event logs, repeated dumps, and hardware signals. If the evidence is incomplete, state the confidence level and the missing evidence.

Do not modify the original `.dmp` file. Work on copies or read-only inputs when possible.

Only analyze dumps the user intentionally provides. Do not scan `C:\Windows\Minidump`, `C:\Windows\MEMORY.DMP`, user profiles, drives, or network shares unless the user explicitly asks. If the user says they put a dump in the project but does not name it, list `.dmp`, `.mdmp`, or `.cab` files only inside the current workspace and ask which one to analyze if there is more than one.

## Workflow

1. Establish scope.
   - Record the user-provided dump path, dump type, file size, timestamp, Windows version, machine model, recent driver/software/hardware changes, and whether artifacts were collected on the crashed machine.
   - If multiple dumps exist, analyze at least two before blaming a component unless one dump has direct verifier, WHEA, or stack evidence.

2. Generate debugger and host artifacts.
   - Prefer `scripts/collect-bsod-evidence.ps1` on Windows:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File <skill>/scripts/collect-bsod-evidence.ps1 -DumpPath <dump.dmp> -OutputDirectory <analysis-dir>
```

   - If the script cannot run, manually use CDB/KD/WinDbg with Microsoft symbols:

```powershell
cdb.exe -z <dump.dmp> -y "srv*C:\Symbols*https://msdl.microsoft.com/download/symbols" -c ".reload /f; !analyze -v; .bugcheck; kv; kp; r; !thread; !process 0 1; lmtn; q"
```

   - If Windows Debugging Tools are missing, do not pretend to decode the raw dump from bytes. Use `references/fallback-tools.md` to choose the best fallback: ask for WinDbg/CDB output, run BlueScreenView if available, run WhoCrashed if available, use DumpChk only for integrity/summary, or ask the user whether they approve uploading the dump to an online service such as OSR Online.

3. Check analysis quality before diagnosis.
   - Confirm symbols loaded well enough for kernel and suspect modules.
   - Note warnings such as wrong symbols, unloaded module gaps, corrupt dump, paged-out data, missing private symbols, or minidump limitations.
   - Treat local host inventory as supporting evidence only when it was collected on the crashed machine.

4. Diagnose from strongest evidence to weakest.
   - Read bugcheck code and parameters first. Map them to the failure class.
   - Inspect `FAULTING_THREAD`, `PROCESS_NAME`, trap/context records, and stack frames with `kv`, `kp`, `.trap`, `.cxr`, `r`, and `ln`.
   - Inspect suspect modules with `lmvm <module>` and loaded drivers with `lmtn`.
   - Check blackbox data (`!blackboxbsd`, `!blackboxpnp`, `!blackboxntfs`, `!blackboxwinlogon`) for boot, storage, PnP, and session clues.
   - Correlate with System events, driver versions, recent updates, storage/ACPI/WHEA events, and repeated crash patterns.

5. Attribute responsibility carefully.
   - High confidence: driver verifier names a driver; stack shows a third-party driver executing at the fault; WHEA records identify a hardware bank/component; repeated dumps converge on the same module/path; storage/GPU/network failures align with device events.
   - Medium confidence: a third-party driver is adjacent to the failing stack and class of bugcheck, but the direct instruction is in Windows code; event logs or recent changes support it.
   - Low confidence: only `ntoskrnl.exe`, `hal.dll`, `win32k*.sys`, `dxgkrnl.sys`, or a user process name appears without corroboration.

6. Produce the report.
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

- `references/windbg-triage.md`: command guide and bugcheck interpretation hints.
- `references/fallback-tools.md`: what to do when WinDbg/CDB/KD are not installed locally.
- `references/root-cause-rubric.md`: evidence hierarchy and attribution rules.
- `references/report-template.md`: concise final report structure.

## Failure Modes To Avoid

- Do not blame `ntoskrnl.exe`, `hal.dll`, `win32kfull.sys`, `dxgkrnl.sys`, or `tcpip.sys` solely because they appear in the crash bucket.
- Do not infer a hardware fault from one minidump unless WHEA, memory diagnostics, SMART, thermal, or repeated random corruption supports it.
- Do not infer a program conflict from `PROCESS_NAME` alone. The process may be the victim.
- Do not mix driver inventory from a different machine with the crashed machine.
- Do not upload `.dmp` files to online analyzers unless the user explicitly approves. Crash dumps can contain private memory, paths, usernames, process data, and sometimes secrets.
- Do not hide uncertainty. A good BSOD report is allowed to say "probable" with explicit next evidence.
