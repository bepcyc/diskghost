#!/usr/bin/env bash
# Publish the already-built dist/ files as the Forgejo release of TAG_NAME.
# The release is created as a draft, every asset is uploaded and verified by
# name+size, and only then is the draft flag cleared: a partial release is
# never visible as the install source.
set -euo pipefail

api="${FORGEJO_API:-http://homeassistant:3000/api/v1}"
repo="${REPO:?REPO is required, for example bepcyc/diskghost}"
tag="${TAG_NAME:?TAG_NAME is required}"
token="${RELEASE_TOKEN:?RELEASE_TOKEN is required}"
dist="${DIST_DIR:-dist}"

shopt -s nullglob
files=("$dist"/*)
if [ "${#files[@]}" -eq 0 ]; then
    echo "no release assets in $dist" >&2
    exit 1
fi
for f in "${files[@]}"; do
    [ -f "$f" ] || {
        echo "release asset is not a file: $f" >&2
        exit 1
    }
done

auth=(-H "Authorization: token $token")
json=(-H "Content-Type: application/json")

notes=$(awk -v head="## [${tag#v}]" '
    index($0, head) == 1 {found=1; next}
    found && index($0, "## [") == 1 {exit}
    found {print}
' CHANGELOG.md)
if ! python3 scripts/check_changelog_contemporaneity.py --validate-release-section "${tag#v}"; then
    echo "no visible structured changelog bullets for $tag; run scripts/check-release.sh first" >&2
    exit 1
fi
release_json="$(curl -sk "${auth[@]}" "$api/repos/$repo/releases/tags/$tag" || true)"
release_id="$(printf '%s' "$release_json" | jq -r '.id // empty' 2>/dev/null || true)"
if [ -z "$release_id" ]; then
    payload="$(jq -n --arg tag "$tag" --arg body "$notes" \
        '{tag_name: $tag, name: $tag, body: $body, draft: true, prerelease: false}')"
    created="$(curl -sk -f -X POST "${auth[@]}" "${json[@]}" -d "$payload" \
        "$api/repos/$repo/releases")"
    release_id="$(printf '%s' "$created" | jq -r '.id // empty')"
else
    # Re-runs must not leave old or foreign assets in this release.
    curl -sk -f -X PATCH "${auth[@]}" "${json[@]}" \
        -d "$(jq -n --arg body "$notes" '{draft:true, body:$body}')" \
        "$api/repos/$repo/releases/$release_id" >/dev/null
fi
if [ -z "$release_id" ]; then
    echo "failed to create or fetch release id for $tag" >&2
    exit 1
fi

assets_json="$(curl -sk -f "${auth[@]}" "$api/repos/$repo/releases/$release_id/assets")"
while IFS= read -r old_id; do
    [ -n "$old_id" ] || continue
    curl -sk -f -X DELETE "${auth[@]}" \
        "$api/repos/$repo/releases/$release_id/assets/$old_id" >/dev/null
done < <(printf '%s' "$assets_json" | jq -r '.[].id // empty')

for f in "${files[@]}"; do
    fname="$(basename "$f")"
    encoded="$(jq -rn --arg v "$fname" '$v|@uri')"
    curl -sk -f -X POST "${auth[@]}" \
        -F "attachment=@${f}" \
        "$api/repos/$repo/releases/$release_id/assets?name=$encoded" >/dev/null
    echo "uploaded $fname"
done

assets_json="$(curl -sk -f "${auth[@]}" "$api/repos/$repo/releases/$release_id/assets")"
expected_count="${#files[@]}"
actual_count="$(printf '%s' "$assets_json" | jq 'length')"
if [ "$actual_count" != "$expected_count" ]; then
    echo "asset count mismatch after upload: expected $expected_count, got $actual_count" >&2
    exit 1
fi
for f in "${files[@]}"; do
    fname="$(basename "$f")"
    local_size="$(stat -c '%s' "$f")"
    remote_size="$(printf '%s' "$assets_json" | jq -r --arg n "$fname" \
        'map(select(.name == $n)) | if length == 1 then .[0].size else empty end')"
    if [ -z "$remote_size" ] || [ "$remote_size" != "$local_size" ]; then
        echo "asset verification failed for $fname: local=$local_size remote=${remote_size:-missing-or-duplicate}" >&2
        exit 1
    fi
done

curl -sk -f -X PATCH "${auth[@]}" "${json[@]}" -d '{"draft":false}' \
    "$api/repos/$repo/releases/$release_id" >/dev/null
echo "published $tag with $expected_count assets"
