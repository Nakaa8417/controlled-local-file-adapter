# Security policy

## Current boundary

CLFA v0.2 is local-only and read-only with respect to the selected source. It writes
only to the explicitly supplied output directory, which must be outside that source.
It does not contain networking code or destructive file operations.

An inventory requires a checksummed task contract that binds the task to one exact
source root, an expiry, permissions, and file/byte limits. The checksum detects edits
but is not an identity signature. Keep task contracts private because they contain an
absolute local path.

Tokenized path mode uses HMAC-SHA-256 with a reusable 256-bit local key. The key is
embedded in the private task contract so the inventory can run, but only its
fingerprint is written to manifests. Never publish contracts or redaction-key files.
Hash checkpoints are checksummed, bound to one contract checksum, and contain only
the manifest path identifiers selected by that contract.

The v0.3 interface is a local Tk application. It starts the existing CLI in a local
child process without a shell and does not add networking. Private keys and contracts
are stored under the current user's local application configuration directory. A
Windows launcher is included for double-click use; it does not install dependencies
or change source files.

## Important limitations

- A user with access to the output manifest can see relative filenames and metadata.
- `--hash` reads complete file contents and may take time on large archives.
- File metadata can change while a scan is running; the manifest is a point-in-time
  observation, not a filesystem transaction.
- Permissions, locked files, and transient I/O errors are recorded and require review.
- This alpha release has not received an independent security audit.
- Digitally signed contracts are not yet implemented.
- The Windows launcher and Python source are not code-signed installers.

## Reporting a vulnerability

Open a GitHub security advisory or a minimally descriptive issue that does not expose
private file paths, filenames, or archive contents.

