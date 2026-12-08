# Windows PE triage

Read PE32 or PE32+ EXEs and DLLs as data and emit a JSON report with SHA-256,
machine code, entry-point RVA, and section offsets, sizes, permissions, and
byte entropy. Python 3.11 is sufficient. Supply one or more file paths.

    python pe_triage.py path/to/example.exe path/to/example.dll

The CLI reports readable files even when another input fails. Exit status 2
means at least one file could not be inspected.

## Analyst exercise

Run the CLI on a known benign executable. Compare its SHA-256 with your
platform's file-hash command, then import the same file into Ghidra and check
the entry-point RVA and executable section boundaries. Record the file hash,
matched fields, and any discrepancy. In Ghidra, compare the entry address
minus the image base to the reported RVA.

Entropy measures byte distribution. Use it to pick a section for manual
inspection and record what you observe there. Use regular imports to choose a function to inspect in Ghidra's Imports
view. Follow its cross-references and document an observed use. For example,
both Windows Notepad samples inspected here imported GetProcAddress. Its
presence establishes a static dependency and leaves actual execution behavior
open. The CLI lists imports by name or ordinal. It preserves layout results
and adds import_error when import decoding fails. Delay-loaded imports and
signature verification require follow-up analysis.

