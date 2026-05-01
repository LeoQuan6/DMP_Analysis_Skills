# Root Cause Rubric

## Evidence Hierarchy

1. Direct verifier or hardware record.
   - Driver Verifier bugcheck naming a third-party driver.
   - WHEA error record identifying CPU cache, memory hierarchy, PCIe, storage, or bus source.
   - Device stack or IRP directly blocked by a named driver in a power/I/O crash.

2. Direct execution evidence.
   - Faulting instruction pointer in a third-party module.
   - Trap/context record points into a driver and the access type matches the bugcheck parameters.
   - Multiple dumps converge on the same third-party module, device class, or call path.

3. Corroborated circumstantial evidence.
   - Third-party driver adjacent to the stack and event logs/recent installs align.
   - Storage, disk, WHEA, display, PnP, or ACPI events appear near the crash.
   - Driver timestamp/version is obsolete or known from vendor context to match the failing class.

4. Weak evidence.
   - `PROCESS_NAME` only.
   - Windows kernel module only.
   - One crash bucket without symbols, context records, or repeated dumps.

## Attribution Rules

- Name a program conflict only when the dump implicates its kernel driver, service, filter driver, or hook. User-mode process names are not enough.
- Name a hardware component only when WHEA, memory diagnostics, SMART/storage errors, thermal/power data, repeated random corruption, or component-specific bugchecks support it.
- Name RAM as likely only after considering driver memory corruption. One `MEMORY_MANAGEMENT` dump is not proof of bad RAM.
- Name GPU as likely when TDR bugchecks align with display miniport stack, GPU reset events, power/thermal symptoms, or repeated graphics workload failures.
- Name storage as likely when in-page, NTFS, volmgr, storport, disk, controller, SMART, or repeated I/O timeout evidence exists.
- Name BIOS/firmware/overclocking when WHEA/watchdog patterns align with CPU, PCIe, sleep/resume, microcode, or unstable clock/voltage conditions.

## Confidence Scale

- High: direct verifier/WHEA/device-stack evidence or repeated dumps consistently identify the same component.
- Medium: strong stack adjacency plus corroborating logs, versions, timing, or recent changes.
- Low: plausible class of failure but incomplete dump, bad symbols, single crash, or no corroboration.

## Recommended Next Steps By Category

- Suspect driver/software: update or roll back the specific driver, remove the associated software temporarily, check vendor changelog, run Driver Verifier against non-Microsoft drivers if safe, and retest.
- Suspect RAM: disable overclock/XMP/EXPO first, run Windows Memory Diagnostic plus MemTest86 or equivalent, test one DIMM at a time, check motherboard QVL and BIOS.
- Suspect CPU/firmware/overclock: reset BIOS defaults, update BIOS/UEFI and chipset drivers, check thermals, remove undervolt/overclock, inspect WHEA event details.
- Suspect GPU: clean install display driver, remove overlays/OC tools, test stock clocks, check PSU power cabling and thermals, run GPU stress tests.
- Suspect storage: back up data first, check SMART/vendor diagnostics, update storage/NVMe/controller drivers and firmware, inspect cabling and disk events.
- Suspect power/ACPI/device: update BIOS/chipset/device drivers, test sleep/hibernate disabled, inspect USB/dock/peripheral drivers, check `0x9F` blocked IRPs.
