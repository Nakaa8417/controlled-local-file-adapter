# Contributing

Contributions are welcome when they preserve the read-only safety boundary.

1. Open an issue describing the need and expected evidence.
2. Keep source scanning separate from report writing.
3. Add tests for Unicode paths, scope escape, symlinks, and error handling where relevant.
4. Run `python -m unittest discover -s tests -v`.
5. Do not include real archive contents, private paths, credentials, or project documents.

Pull requests that add copy, move, rename, overwrite, delete, upload, telemetry, or
implicit network behaviour will not be accepted into the read-only core.
