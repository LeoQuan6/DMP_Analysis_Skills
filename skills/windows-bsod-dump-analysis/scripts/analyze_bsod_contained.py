from __future__ import annotations

import argparse
import csv
import hashlib
import json
import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path


EXPECTED_ZIP_SHA256 = "DF57D4C9418DD2771035F2F7B70952CAEB20D2269AF683A0AB0665125C821479"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def bugcheck_class(code: str) -> str:
    if not code:
        return "Unknown"
    normalized = code.strip().lower()
    if normalized.startswith("0x"):
        normalized = normalized[2:]
    value = int(normalized, 16)
    mapping = {
        0x0000000A: "Driver or memory access at invalid IRQL",
        0x000000D1: "Driver touched invalid memory at high IRQL",
        0x00000050: "Invalid nonpaged memory reference; driver or memory corruption",
        0x0000001A: "Memory manager detected corruption",
        0x0000004E: "PFN list corruption; memory or driver corruption",
        0x00000109: "Kernel structure corruption",
        0x00000124: "WHEA hardware error path",
        0x0000009C: "Machine check hardware error path",
        0x00000101: "CPU watchdog timeout",
        0x00000116: "GPU/display TDR failure",
        0x00000117: "GPU/display TDR timeout",
        0x00000133: "DPC watchdog timeout; storage/network/USB/GPU driver possible",
        0x0000009F: "Driver power state failure",
        0x0000007A: "Kernel data inpage; storage or memory path",
        0x000000F4: "Critical object termination; often storage path",
        0x000000EF: "Critical process died; storage or system corruption possible",
        0x00000139: "Kernel security check failure; corruption path",
        0x000000C2: "Bad pool caller; driver memory misuse",
        0x000000C4: "Driver Verifier detected violation",
        0x000000C5: "Driver corrupted pool",
        0x000000C6: "Driver modified freed pool",
        0x000000D6: "Driver accessed memory beyond allocation",
    }
    return mapping.get(value, "Unmapped bugcheck class; use code-specific references")


def driver_confidence(driver: str) -> str:
    if not driver:
        return "Low"
    weak_modules = {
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
        "ntfs.sys",
    }
    return "Low" if driver.lower() in weak_modules else "Medium"


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists() or path.stat().st_size == 0:
        return []
    data = path.read_bytes()
    for encoding in ("utf-8-sig", "utf-16", "mbcs", "cp1252"):
        try:
            text = data.decode(encoding)
            break
        except (LookupError, UnicodeDecodeError):
            continue
    else:
        text = data.decode("utf-8", errors="replace")
    return list(csv.DictReader(text.splitlines()))


def run_bluescreenview(exe: Path, dump: Path, output: Path) -> dict[str, object]:
    exports = {
        "csv": output / "bluescreenview.csv",
        "text": output / "bluescreenview.txt",
        "html": output / "bluescreenview.html",
    }
    commands = {
        "csv": [str(exe), "/LoadFrom", "3", "/SingleDumpFile", str(dump), "/scomma", str(exports["csv"])],
        "text": [str(exe), "/LoadFrom", "3", "/SingleDumpFile", str(dump), "/stext", str(exports["text"])],
        "html": [str(exe), "/LoadFrom", "3", "/SingleDumpFile", str(dump), "/shtml", str(exports["html"])],
    }
    exit_codes = {}
    for name, command in commands.items():
        try:
            completed = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            if getattr(exc, "winerror", None) == 740:
                raise SystemExit(
                    "Bundled BlueScreenView requires an elevated Windows process. "
                    "Run the agent or terminal as Administrator, then retry the same command."
                ) from exc
            raise
        exit_codes[name] = completed.returncode
    return {"exports": exports, "exit_codes": exit_codes}


def build_report(rows: list[dict[str, str]], dump: Path, dump_hash: str, exports: dict[str, Path]) -> str:
    lines = [
        "# Self-Contained BSOD Triage",
        "",
        "Analysis engine: bundled NirSoft BlueScreenView v1.55 x64.",
        "Scope: offline triage only. This does not load Microsoft symbols or run WinDbg kernel extensions.",
        "",
    ]

    if not rows:
        lines += [
            "## Conclusion",
            "",
            "BlueScreenView did not produce a crash row for this dump. The dump may be unsupported, empty, corrupt, or not a minidump-style BSOD file.",
            "",
        ]
    else:
        row = rows[0]
        bugcheck_string = row.get("Bug Check String", "")
        bugcheck_code = row.get("Bug Check Code", "")
        caused_by_driver = row.get("Caused By Driver", "")
        caused_by_address = row.get("Caused By Address", "")
        crash_address = row.get("Crash Address", "")
        company = row.get("Company", "")
        file_description = row.get("File Description", "")
        product_name = row.get("Product Name", "")
        file_version = row.get("File Version", "")
        confidence = driver_confidence(caused_by_driver)
        try:
            class_text = bugcheck_class(bugcheck_code)
        except ValueError:
            class_text = "Unknown"

        lines += [
            "## Conclusion",
            "",
            f"Most likely lead: `{caused_by_driver}`" if caused_by_driver else "Most likely lead: not identified by BlueScreenView",
            f"Confidence: {confidence}",
            "",
            "This is a probable lead from stack/module heuristics, not a final WinDbg-backed root cause.",
            "",
            "## Key Evidence",
            "",
            f"- Dump file: `{dump.name}`",
            f"- Bugcheck: `{bugcheck_code} {bugcheck_string}`",
            f"- Bugcheck class: {class_text}",
            f"- Caused by driver: `{caused_by_driver}`",
            f"- Caused by address: `{caused_by_address}`",
            f"- Crash address: `{crash_address}`",
            f"- Driver metadata: {file_description}; {product_name}; {company}; {file_version}",
            "",
            "## Recommended Actions",
            "",
        ]
        if confidence == "Medium":
            lines += [
                f"1. Map `{caused_by_driver}` to the installed software or hardware vendor, then update, roll back, or temporarily remove that driver/software.",
                "2. Check whether other dumps implicate the same driver before making a permanent hardware conclusion.",
                "3. If crashes continue, run WinDbg/CDB/KD analysis or provide multiple dumps for correlation.",
            ]
        else:
            lines += [
                "1. Do not blame the named Windows module alone; collect another dump or run a WinDbg/CDB/KD pass if possible.",
                "2. Check recent driver, BIOS, GPU, storage, antivirus, VPN, virtualization, or overclocking changes.",
                "3. If bugchecks vary randomly, test memory/overclocking stability before replacing hardware.",
            ]
        lines.append("")

    lines += [
        "## Artifacts",
        "",
        f"- CSV: `{exports['csv']}`",
        f"- Text: `{exports['text']}`",
        f"- HTML: `{exports['html']}`",
        f"- Dump SHA256: `{dump_hash}`",
        "",
        "## Limitations",
        "",
        "- BlueScreenView's driver attribution is not 100% accurate.",
        "- This mode cannot decode WHEA records, IRPs, verifier state, pool corruption details, or private symbols.",
        "- Treat single-dump conclusions as provisional unless the same driver or hardware class repeats.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Self-contained BSOD minidump triage using bundled BlueScreenView.")
    parser.add_argument("--dump", "-d", required=True, help="Path to the user-provided .dmp file.")
    parser.add_argument("--output", "-o", help="Output directory for reports.")
    args = parser.parse_args()

    dump = Path(args.dump).resolve()
    if not dump.is_file():
        raise SystemExit(f"Dump file not found: {dump}")

    skill_root = Path(__file__).resolve().parents[1]
    zip_path = skill_root / "assets" / "bluescreenview" / "bluescreenview-x64.zip"
    if not zip_path.is_file():
        raise SystemExit(f"Bundled BlueScreenView ZIP is missing: {zip_path}")
    zip_hash = sha256(zip_path)
    if zip_hash != EXPECTED_ZIP_SHA256:
        raise SystemExit(f"Bundled BlueScreenView ZIP hash mismatch: {zip_hash}")

    if args.output:
        output = Path(args.output).resolve()
    else:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        output = dump.parent / f"{dump.stem}-contained-bsod-analysis-{stamp}"
    output.mkdir(parents=True, exist_ok=True)

    runtime = output / "_runtime" / "bluescreenview"
    runtime.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path) as z:
        z.extractall(runtime)

    exe = runtime / "BlueScreenView.exe"
    if not exe.is_file():
        raise SystemExit("BlueScreenView.exe was not found after extracting the bundled ZIP.")

    result = run_bluescreenview(exe, dump, output)
    exports = result["exports"]
    rows = read_csv_rows(exports["csv"])
    dump_hash = sha256(dump)
    report = build_report(rows, dump, dump_hash, exports)

    report_path = output / "triage-report.md"
    manifest_path = output / "manifest.json"
    report_path.write_text(report, encoding="utf-8")
    manifest = {
        "dump_path": str(dump),
        "dump_name": dump.name,
        "dump_size_bytes": dump.stat().st_size,
        "dump_sha256": dump_hash,
        "output_directory": str(output),
        "bluescreenview_zip": str(zip_path),
        "bluescreenview_zip_sha256": zip_hash,
        "bluescreenview_exe": str(exe),
        "bluescreenview_exit_codes": result["exit_codes"],
        "bluescreenview_csv": str(exports["csv"]),
        "bluescreenview_text": str(exports["text"]),
        "bluescreenview_html": str(exports["html"]),
        "triage_report": str(report_path),
        "row_count": len(rows),
        "runtime_note": "Runtime files are left in the output directory.",
        "collected_at": datetime.now().isoformat(),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    print("Self-contained BSOD triage complete.")
    print(f"Output directory: {output}")
    print(f"Report: {report_path}")
    print(f"Manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
