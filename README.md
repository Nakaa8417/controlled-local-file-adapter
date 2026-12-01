# Controlled Local File Adapter (CLFA)

CLFA is a **local-only, contract-scoped, read-only** command-line tool for file
inventory, SHA-256 duplicate detection, and manifest comparison.

It is deliberately a standalone generic utility. It contains no project archive,
project documents, user paths, credentials, or cloud connection.

## Safety model

- Scans only the source directory explicitly supplied for the current command.
- Requires a checksummed, expiring task contract before an inventory can run.
- Enforces contract limits for file count and file-content bytes read.
- Does not follow directory symlinks.
- Rejects an output directory located inside the scanned source.
- Does not copy, move, rename, overwrite, or delete source files.
- Does not upload files or contact a network service.
- Records relative paths only; the absolute source path is not written to manifests.
- Hashing file contents is opt-in with `--hash`.
- Writes a path-minimised evidence record with a unique evidence ID.
- Stops when the operator creates a `CANCEL` file in the output directory.

This is an alpha pilot. Use it first on disposable test data and inspect its output
before using it on an important archive.

## Requirements

- Python 3.11 or newer
- No third-party runtime dependencies

## Install for development

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -e .
```

## 1. Create a task contract

The contract binds one task to one exact local source root. The default validity is
24 hours. Store the contract outside the source directory because it contains the
authorised absolute local path.

```bash
clfa create-contract "C:\path\to\archive" \
  --output "C:\path\to\clfa-results\task-contract.json" \
  --task-id "ARCHIVE-PILOT-001" \
  --max-files 100000 \
  --max-bytes-read 107374182400 \
  --hash
```

Omit `--hash` for metadata-only access. Any change to the JSON invalidates its
checksum and blocks execution. A checksum detects accidental or unauthorised edits;
it is not a digital signature.

## 2. Run the authorised inventory

Choose an output directory **outside** the source being scanned:

```bash
clfa inventory "C:\path\to\clfa-results\task-contract.json" \
  --output "C:\path\to\clfa-results\archive-original"
```

Outputs:

- `manifest.json` for controlled machine comparison
- `manifest.csv` for review in Excel
- `audit.json` with the contract checksum, status, evidence ID, and summary

To request a safe stop during a run, create an empty file named `CANCEL` in the
output directory. The source remains unchanged.

## Compare original and organised manifests

```bash
clfa compare \
  "C:\path\to\results-original\manifest.json" \
  "C:\path\to\results-organised\manifest.json" \
  --output "C:\path\to\comparison.json"
```

The comparison reports:

- paths found only in the first manifest;
- paths found only in the second manifest;
- changed records;
- unchanged records.

It reports evidence only. It performs no remediation.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Status and roadmap

Version `0.2.0` adds the controlled task-contract layer. Planned work is tracked in
[`ROADMAP.md`](ROADMAP.md). Any future write capability must be developed as a
separate, disabled-by-default component with explicit approval gates; it is not part
of this repository's current safety boundary.

## License

MIT. See [`LICENSE`](LICENSE).

