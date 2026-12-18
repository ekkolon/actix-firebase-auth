#!/usr/bin/env bash
# Run in a clean checkout. This library intentionally ignores Cargo.lock.
set -euo pipefail

revision=${1:?expected commit required}
test "$(git rev-parse HEAD)" = "$revision"
metadata=$(cargo metadata --format-version=1 --no-deps)
version=$(jq -er '.packages | select(length == 1) | .[0] | select(.name == "actix-firebase-auth") | .version' <<< "$metadata")
target=$(jq -er '.target_directory' <<< "$metadata")
crate="actix-firebase-auth-$version"

if [[ ! -f Cargo.lock ]]; then
  cargo generate-lockfile
fi
cargo package --locked --all-features
archive="$target/package/$crate.crate"
tar -xOf "$archive" "$crate/.cargo_vcs_info.json" |
  jq -e --arg sha "$revision" '.git.sha1 == $sha and (.git.dirty // false) == false and .path_in_vcs == ""' >/dev/null

# Use Cargo's verified, unpacked sources with the package's own lockfile.
manifest="$target/package/$crate/Cargo.toml"
cargo test --manifest-path "$manifest" --target-dir "$target" --locked --all-features
