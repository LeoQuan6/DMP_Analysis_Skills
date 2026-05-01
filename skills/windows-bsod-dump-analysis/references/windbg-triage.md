# WinDbg Triage Reference

## Setup

Use Microsoft public symbols unless the user provides private symbols:

```text
srv*C:\Symbols*https://msdl.microsoft.com/download/symbols
```

Preferred command batch for first pass:

```text
.sympath srv*C:\Symbols*https://msdl.microsoft.com/download/symbols; .reload /f; vertarget; !analyze -v; .bugcheck; kv; kp; r; !thread; !process 0 1; !sysinfo machineid; !sysinfo smbios; !blackboxbsd; !blackboxpnp; !blackboxntfs; !blackboxwinlogon; lmtn
```

If stack context exists, inspect it:

```text
.trap <trap-frame>
.cxr <context-record>
r
kv
ln <address>
u <address>
lmvm <module>
```

## High-Value Commands

- `!analyze -v`: initial bucket, bugcheck text, parameters, stack, modules.
- `.bugcheck`: raw code and parameters.
- `kv`, `kp`, `kb`: stack with parameters; compare outputs when stack looks odd.
- `.trap`, `.cxr`: switch to processor context at fault.
- `ln <address>`: resolve nearest symbol for an address.
- `lmvm <module>`: module path, timestamp, vendor, image name.
- `lmtn`: loaded modules sorted by name and timestamp.
- `!thread`, `!process 0 1`: current thread/process context.
- `!irp <addr>`, `!devstack <devobj>`, `!drvobj <driver> 2`: device/driver stack evidence for I/O and power crashes.
- `!whea`, `!errrec <addr>`: hardware error records when available.
- `!blackboxbsd`, `!blackboxpnp`, `!blackboxntfs`, `!blackboxwinlogon`: boot, device, filesystem, and logon blackbox data.
- `!locks`, `!stacks 2`: deadlock/hang support when full dumps are available.
- `!pool <addr>`, `!poolval <addr>`, `!pte <addr>`: memory corruption support.

## Bugcheck Hints

- `0xA IRQL_NOT_LESS_OR_EQUAL`: driver touched invalid memory at high IRQL. Check trap frame, instruction pointer, stack driver.
- `0xD1 DRIVER_IRQL_NOT_LESS_OR_EQUAL`: stronger driver signal than `0xA`; inspect the driver executing at the fault and recent network/storage/filter drivers.
- `0x3B SYSTEM_SERVICE_EXCEPTION`, `0x7E SYSTEM_THREAD_EXCEPTION_NOT_HANDLED`: often driver or memory corruption; verify context record and faulting module.
- `0x50 PAGE_FAULT_IN_NONPAGED_AREA`: invalid memory access; may be driver, RAM, or stale pointer. Look for stable driver evidence before blaming hardware.
- `0x1A MEMORY_MANAGEMENT`, `0x4E PFN_LIST_CORRUPT`: memory manager detected corruption. Driver verifier or repeated random failures help distinguish software from RAM.
- `0x109 CRITICAL_STRUCTURE_CORRUPTION`: kernel structure corruption; often driver, patching, overclocking, or memory fault.
- `0x124 WHEA_UNCORRECTABLE_ERROR`, `0x9C MACHINE_CHECK_EXCEPTION`: hardware/firmware path. Decode WHEA records before naming CPU/RAM/PCIe/storage.
- `0x101 CLOCK_WATCHDOG_TIMEOUT`: CPU core did not respond; check overclocking, BIOS, microcode, thermal, virtualization, and rare driver spinlocks.
- `0x116 VIDEO_TDR_FAILURE`, `0x117 VIDEO_TDR_TIMEOUT_DETECTED`: GPU stack, display driver, power, thermal, or failing GPU.
- `0x133 DPC_WATCHDOG_VIOLATION`: long DPC/ISR; inspect stack for storage/network/USB/GPU drivers.
- `0x9F DRIVER_POWER_STATE_FAILURE`: power IRP or device state issue; inspect `!irp`, `!devstack`, PnP blackbox, sleep/resume timing.
- `0x7A KERNEL_DATA_INPAGE_ERROR`, `0xF4 CRITICAL_OBJECT_TERMINATION`, `0xEF CRITICAL_PROCESS_DIED`: often storage, filesystem, controller, filter driver, or disk health when I/O errors are present.
- `0x139 KERNEL_SECURITY_CHECK_FAILURE`: list/cookie/corruption; inspect parameter meaning and stack.
- `0xC2 BAD_POOL_CALLER`, `0xC4 DRIVER_VERIFIER_DETECTED_VIOLATION`, `0xC5 DRIVER_CORRUPTED_EXPOOL`, `0xC6 DRIVER_CAUGHT_MODIFYING_FREED_POOL`, `0xD6 DRIVER_PAGE_FAULT_BEYOND_END_OF_ALLOCATION`: strong driver/verifier/memory corruption evidence.

## Symbol and Dump Limitations

Minidumps often omit pool contents, full process memory, and historical state. State "not present in minidump" rather than guessing. If symbols are bad, rerun with a clean symbol cache or `!sym noisy` and document unresolved modules.
