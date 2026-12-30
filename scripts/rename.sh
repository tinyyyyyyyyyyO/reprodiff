#!/usr/bin/env bash
# Rename the product in one command.
# Usage: scripts/rename.sh <new-name>
# Rewrites product-name.txt, crate package names and directories named
# "<old>*", and references in tracked text files. Review with git diff.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <new-name>" >&2
  exit 2
fi
new="$1"
if ! [[ "$new" =~ ^[a-z][a-z0-9-]*$ ]]; then
  echo "new name must match ^[a-z][a-z0-9-]*$" >&2
  exit 2
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
old="$(tr -d '[:space:]' < crates/reprodiff-core/product-name.txt)"
if [ "$old" = "$new" ]; then
  echo "already named $new"
  exit 0
fi

# Rename directories deepest-first so parent renames do not invalidate paths.
while IFS= read -r d; do
  base="$(basename "$d")"
  git mv "$d" "$(dirname "$d")/$new${base#"$old"}"
done < <(git ls-files | xargs -n1 dirname | sort -u | awk -v old="$old" -F/ '{ if ($NF ~ "^" old) print }' | awk '{ print length, $0 }' | sort -rn | cut -d' ' -f2-)

printf '%s\n' "$new" > "crates/$new-core/product-name.txt"

# Replace the old name in tracked text files, including Cargo manifests.
git ls-files -z | xargs -0 grep -Il "$old" -- 2>/dev/null | while IFS= read -r f; do
  sed -i "s/$old/$new/g" "$f"
done

echo "renamed $old -> $new; review with: git diff --stat && cargo test --workspace"
