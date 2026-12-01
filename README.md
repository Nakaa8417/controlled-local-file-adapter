# Controlled Local File Adapter (CLFA)

CLFA is a **local-only, task-scoped, read-only** command-line tool for file inventory,
SHA-256 duplicate detection, and manifest comparison.

It is deliberately a standalone generic utility. It contains no project archive,
project documents, user paths, credentials, or cloud connection.

## Safety model

- Scans only the source directory explicitly supplied for the current command.
- Does not follow directory symlinks.
- Rejects an output directory located inside the scanned source.
- Does not implement copy, move, rename, overwrite, or delete operations.
- Does not upload files or contact a network service.
- Records relative paths only; the absolute source path is not written to manifests.
- Hashing file contents is opt-in with `--hash`.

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

## Create an inventory

Choose an output directory **outside** the source being scanned:

```bash
clfa inventory "C:\path\to\archive" \
  --output "C:\path\to\clfa-results\archive-original" \
  --task-id "ARCHIVE-PILOT-001" \
  --hash
```

Outputs:

- `manifest.json` for controlled machine comparison
- `manifest.csv` for review in Excel

Without `--hash`, CLFA reads metadata only. With `--hash`, it reads file bytes to
calculate SHA-256 values and identify exact duplicate content.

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

Version `0.1.0` is the minimal read-only core. Planned work is tracked in
[`ROADMAP.md`](ROADMAP.md). Any future write capability must be developed as a
separate, disabled-by-default component with explicit approval gates; it is not part
of this repository's current safety boundary.

## License

MIT. See [`LICENSE`](LICENSE).

