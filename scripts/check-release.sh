#!/usr/bin/env bash
# Release gate: facts a tag alone does not prove.
#   1. The tag's version is what every package declares (workspace Cargo.toml,
#      gui/src-tauri/Cargo.toml, gui/src-tauri/tauri.conf.json).
#   2. The tagged commit is reachable from main — a release cut from an
#      unmerged side branch ships code nobody lands.
# Run it before tagging: scripts/check-release.sh v0.15.2
set -euo pipefail
cd "$(dirname "$0")/.."

want="${1#v}"
[ -n "$want" ] || {
    echo "usage: $0 v<version>" >&2
    exit 2
}

ws=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
gui_cargo=$(sed -n 's/^version = "\(.*\)"/\1/p' gui/src-tauri/Cargo.toml | head -1)
tauri=$(sed -n 's/.*"version": "\(.*\)",/\1/p' gui/src-tauri/tauri.conf.json | head -1)
echo "tag=$want workspace=$ws gui-cargo=$gui_cargo tauri=$tauri"
for v in "$ws" "$gui_cargo" "$tauri"; do
    if [ "$v" != "$want" ]; then
        echo "FAIL: version $v does not match tag $want" >&2
        exit 1
    fi
done

[ -f CHANGELOG.md ] || {
    echo "FAIL: CHANGELOG.md is missing" >&2
    exit 1
}
section=$(awk -v head="## [$want]" '
    index($0, head) == 1 {found=1; next}
    found && index($0, "## [") == 1 {exit}
    found {print}
' CHANGELOG.md)
printf '%s\n' "$section" | grep -Eq '^### .+' || {
    echo "FAIL: CHANGELOG.md has no structured section for $want" >&2
    exit 1
}
printf '%s\n' "$section" | grep -Eq '^-[[:space:]]+[^[:space:]]' || {
    echo "FAIL: CHANGELOG.md section for $want has no change bullets" >&2
    exit 1
}
echo "changelog=$want section present"

# Contemporaneity is commit-granular: since the previous release, every
# content-bearing commit must carry its changelog entry or explicitly declare
# that it is not user-visible. Clean merge commits are exempt only when
# git --remerge-diff proves they add no conflict-resolution/manual content.
# Exclude the tag being released when the workflow runs after that tag object
# already exists locally.
previous=$(git tag --merged HEAD --sort=-v:refname \
    | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' \
    | grep -v -x "v$want" | head -1 || true)
[ -n "$previous" ] || {
    echo "FAIL: no previous release tag found for contemporaneity check" >&2
    exit 1
}
./scripts/check-changelog-contemporaneity.sh "$previous"

# The release remote is `forgejo` for the self-hosted binary release, `fork`
# when this is a personal GitHub fork, else `origin` (the Forgejo CI clone itself).
remote=$(git remote | grep -x forgejo || git remote | grep -x fork || echo origin)
git fetch --quiet --no-tags "$remote" main
git merge-base --is-ancestor HEAD FETCH_HEAD || {
    echo "FAIL: HEAD is not reachable from $remote/main — merge the release branch first" >&2
    exit 1
}
echo "OK: v$want is consistent and reachable from $remote/main"
