# reprodiff report

- Path: `fixtures/pairs/timestamp-drift-nested-tar-gz/left`
- Kind: directory
- Status: modified
- Schema version: 1

## Root causes

| Cause | Occurrences | Remediation |
|---|---|---|
| TIMESTAMP_DRIFT | 1 | Normalize timestamps, for example with SOURCE_DATE_EPOCH or by clamping mtimes. |
| COMPRESSION_HEADER_DIFF | 2 | Pin the compressor and level, and omit gzip header names and timestamps, for example gzip -n. |

### TIMESTAMP_DRIFT

- fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/inner.tar.gz!/gzip!/pkg/config.txt: mtime differs: 1700000000 vs 1700000001

### COMPRESSION_HEADER_DIFF

- fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz: other("compressed-bytes") differs: 582 bytes vs 586 bytes
- fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/inner.tar.gz: other("compressed-bytes") differs: 710 bytes vs 713 bytes

## Differences

- `fixtures/pairs/timestamp-drift-nested-tar-gz/left` (directory, modified)
  - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz` (gzip, modified)
    - compressed-bytes: 582 bytes -> 586 bytes
    - finding **COMPRESSION_HEADER_DIFF**: other("compressed-bytes") differs: 582 bytes vs 586 bytes
    - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip` (tar, modified)
      - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/inner.tar.gz` (gzip, modified)
        - size: 710 -> 713
        - compressed-bytes: 710 bytes -> 713 bytes
        - finding **COMPRESSION_HEADER_DIFF**: other("compressed-bytes") differs: 710 bytes vs 713 bytes
        - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/inner.tar.gz!/gzip` (tar, modified)
          - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/inner.tar.gz!/gzip!/pkg/config.txt` (archive-entry, modified)
            - mtime: 1700000000 -> 1700000001
            - finding **TIMESTAMP_DRIFT**: mtime differs: 1700000000 vs 1700000001
          - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/inner.tar.gz!/gzip!/pkg/data.bin` (archive-entry, identical)
      - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/README` (archive-entry, identical)
