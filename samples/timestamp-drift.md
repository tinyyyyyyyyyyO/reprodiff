# reprodiff report

- Path: `fixtures/pairs/timestamp-drift-nested-tar-gz/left`
- Kind: directory
- Status: modified
- Schema version: 1

## Root causes

| Cause | Occurrences | Remediation |
|---|---|---|
| TIMESTAMP_DRIFT | 1 | Normalize timestamps, for example with SOURCE_DATE_EPOCH or by clamping mtimes. |

### TIMESTAMP_DRIFT

- fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/inner.tar.gz!/gzip!/pkg/config.txt: mtime differs: 1700000000 vs 1700000001

## Differences

- `fixtures/pairs/timestamp-drift-nested-tar-gz/left` (directory, modified)
  - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz` (gzip, modified)
    - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip` (tar, modified)
      - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/inner.tar.gz` (gzip, modified)
        - size: 710 -> 713
        - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/inner.tar.gz!/gzip` (tar, modified)
          - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/inner.tar.gz!/gzip!/pkg/config.txt` (archive-entry, modified)
            - mtime: 1700000000 -> 1700000001
            - finding **TIMESTAMP_DRIFT**: mtime differs: 1700000000 vs 1700000001
          - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/inner.tar.gz!/gzip!/pkg/data.bin` (archive-entry, identical)
      - `fixtures/pairs/timestamp-drift-nested-tar-gz/left/artifact.tar.gz!/gzip!/bundle/README` (archive-entry, identical)
