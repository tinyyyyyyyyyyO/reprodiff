# reprodiff 0.1.0

Compare two builds or inspect a single artifact. This first release includes nested archive comparison, executable inspection, structured JSON and TOML comparisons, and tree, JSON, Markdown and SARIF diff reports.

## Try it

Choose the archive matching your operating system and architecture. Check the file against `SHA256SUMS` and extract it. On Unix, run `./reprodiff --help` from the extracted folder. In Windows PowerShell, run `.\reprodiff.exe --help`.

- Compare two packages with `reprodiff diff first.whl second.whl`.
- Look for embedded build paths with `reprodiff inspect myprogram`.
- Use `--format json` for automation. A difference or truncated comparison returns 1. Operational errors return 2.

## What to expect

Archive members with repeated names are paired by occurrence. Nested comparisons retain their own findings. Files and directories use the same comparison rules for permissions and symlinks.

Large nested inputs may consume substantial memory. Use `--max-depth` and `--max-bytes` to constrain recursion and decompression. Filtered success does not establish byte identity.

[Documentation and examples](https://github.com/tinyyyyyyyyyyO/reprodiff/tree/v0.1.0) · [Report a problem](https://github.com/tinyyyyyyyyyyO/reprodiff/issues)
