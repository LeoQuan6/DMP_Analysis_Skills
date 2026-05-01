# Fallback Tools When WinDbg Is Not Installed

## Decision Order

1. Prefer Microsoft Debugging Tools for Windows.
   - Use WinDbg, CDB, or KD for kernel-mode BSOD dumps.
   - If the user can install tools, ask them to install Debugging Tools for Windows from the Windows SDK or install WinDbg, then rerun the analysis.

2. Use command-line or exportable fallback reports.
   - BlueScreenView can read a single minidump and export text/CSV/HTML/XML. Treat its "Caused By Driver" as a clue, not proof.
   - WhoCrashed can generate readable reports. The home edition is UI-oriented; professional command-line options can analyze a file or directory.
   - DumpChk can validate and summarize a dump, but it is not a root-cause analyzer. It is also included with Debugging Tools for Windows.

3. Use online analysis only with explicit user approval.
   - OSR Online historically provided instant crash dump analysis and currently presents paid/expert crash analysis options. Uploading dumps is a privacy decision, not an agent default.
   - Online output is still usually `!analyze -v`-style triage and must be judged with the same evidence rubric.

4. Use Visual Studio only for the right dump type.
   - Visual Studio is useful for user-mode application dumps and managed/native process dumps.
   - For kernel-mode dumps, Visual Studio documentation points to Debugging Tools for Windows/WDK support; do not rely on it as the primary BSOD analyzer.

5. Do not use generic binary parsing as a substitute.
   - Minidump headers can reveal stream lists, modules, threads, and bugcheck data in some cases, but reliable Windows kernel root-cause analysis requires debugger semantics, symbols, and extension commands.

## Practical Fallback Commands

BlueScreenView, if present:

```powershell
BlueScreenView.exe /LoadFrom 3 /SingleDumpFile "<dump.dmp>" /scomma "<output.csv>"
BlueScreenView.exe /LoadFrom 3 /SingleDumpFile "<dump.dmp>" /stext "<output.txt>"
```

WhoCrashed Professional, if present:

```powershell
WhoCrashedEx.exe /analyzefile:"<dump.dmp>" /outputfile:"<report.htm>"
```

DumpChk, if present:

```powershell
dumpchk.exe -y "srv*C:\Symbols*https://msdl.microsoft.com/download/symbols" "<dump.dmp>"
```

## How To Interpret Fallback Output

- If BlueScreenView/WhoCrashed names a third-party driver, verify whether that driver appears in the stack, device class, event logs, or repeated dumps before assigning blame.
- If only Windows modules are named, report low confidence and ask for WinDbg/CDB output or another dump.
- If DumpChk says the dump is corrupt, report that the dump cannot be trusted and ask for another dump.
- If fallback tools disagree, rank them by evidence detail: debugger stack/context output first, then WhoCrashed with symbols, then BlueScreenView stack/module hints, then DumpChk metadata.

## Privacy

Dumps may contain sensitive data from memory. Never upload, email, or paste a dump to third-party services without explicit approval. Prefer local analysis for customer, enterprise, medical, financial, or credential-sensitive machines.
