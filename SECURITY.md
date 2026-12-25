# Security

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on
[disconnectuss/signwatch](https://github.com/disconnectuss/signwatch/security/advisories/new).
Don't open a public issue. Expect a first reply within a week.

Reports that matter most here:

- signwatch printing a secret value (password, key material) in any output format
- reading files outside the scanned repository (symlinks, path tricks)
- a crafted file making signwatch hang, crash or use unbounded memory
- a signing file it should recognise but misses (a false negative is a security bug for this tool)

## What signwatch does on your machine

It reads files in the folder you scan and runs read-only git commands there: `rev-parse`, `ls-files`,
`rev-list`, `cat-file` and `log`. It makes no network requests and writes nothing except the file given
to `--output`. It has no runtime dependencies.
