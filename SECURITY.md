# Security policy

## Current boundary

CLFA v0.1 is local-only and read-only with respect to the selected source. It writes
only to the explicitly supplied output directory, which must be outside that source.
It does not contain networking code or destructive file operations.

## Important limitations

- A user with access to the output manifest can see relative filenames and metadata.
- `--hash` reads complete file contents and may take time on large archives.
- File metadata can change while a scan is running; the manifest is a point-in-time
  observation, not a filesystem transaction.
- Permissions, locked files, and transient I/O errors are recorded and require review.
- This alpha release has not received an independent security audit.

## Reporting a vulnerability

Open a GitHub security advisory or a minimally descriptive issue that does not expose
private file paths, filenames, or archive contents.

