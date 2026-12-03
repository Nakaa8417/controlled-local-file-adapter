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
- Resumes unchanged SHA-256 work from a checksummed, contract-bound checkpoint.
- Can replace relative paths with stable private tokens for sensitive inventories.

This is an alpha pilot. Use it first on disposable test data and inspect its output
before using it on an important archive.

## Bilingual local interface (v0.3)

On Windows, double-click `CLFA-GUI.bat`. No command entry is required. The interface
provides Arabic and English and exposes only the operational choices:

- source folder;
- results folder;
- task name;
- fast metadata inventory or thorough duplicate scan;
- readable or hidden path names;
- safe start and stop;
- comparison of two generated manifests.

The interface automatically creates and reuses private local contracts and path keys
under the current user's application configuration directory. They are never placed
inside the source archive. A stopped thorough scan resumes when the same source,
results folder, privacy choice, and scan type are selected again while its seven-day
contract remains valid.

## Requirements

- Python 3.10 or newer
- No third-party runtime dependencies

## Install for development

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -e .
```

## 1. Optional: create a reusable path-redaction key

Use the same private key for two related contracts when their tokenized manifests
must be compared. Never publish or commit this key.

```bash
clfa create-redaction-key \
  --output "C:\path\to\clfa-private\redaction-key.json"
```

## 2. Create a task contract

The contract binds one task to one exact local source root. The default validity is
24 hours. Store the contract outside the source directory because it contains the
authorised absolute local path.

```bash
clfa create-contract "C:\path\to\archive" \
  --output "C:\path\to\clfa-results\task-contract.json" \
  --task-id "ARCHIVE-PILOT-001" \
  --max-files 100000 \
  --max-bytes-read 107374182400 \
  --path-mode tokenized \
  --redaction-key "C:\path\to\clfa-private\redaction-key.json" \
  --hash
```

Use `--path-mode relative` and omit `--redaction-key` when readable relative paths
are required. Omit `--hash` for metadata-only access. Any change to the JSON
invalidates its checksum and blocks execution. A checksum detects accidental or
unauthorised edits; it is not a digital signature.

## 3. Run or resume the authorised inventory

Choose an output directory **outside** the source being scanned:

```bash
clfa inventory "C:\path\to\clfa-results\task-contract.json" \
  --output "C:\path\to\clfa-results\archive-original"
```

Outputs:

- `manifest.json` for controlled machine comparison
- `manifest.csv` for review in Excel
- `audit.json` with the contract checksum, status, evidence ID, and summary
- `hash-checkpoint.json` when hashing is enabled

To request a safe stop during a run, create an empty file named `CANCEL` in the
output directory. Remove the marker and repeat the same inventory command to resume.
Only files whose size and modification time still match the contract-bound checkpoint
are reused. The source remains unchanged.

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

Version `0.3.1` adds the bilingual local operator interface on top of the resumable,
privacy-preserving controlled task layer. Planned work is tracked in
[`ROADMAP.md`](ROADMAP.md). Any future write capability must be developed as a
separate, disabled-by-default component with explicit approval gates; it is not part
of this repository's current safety boundary.

## License

MIT. See [`LICENSE`](LICENSE).

