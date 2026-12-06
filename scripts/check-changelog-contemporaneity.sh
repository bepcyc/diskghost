#!/usr/bin/env bash
# Changelog contemporaneity gate: every non-merge commit after the newest
# release tag must either carry its changelog entry in the same commit or
# explicitly declare that it is not user-visible:
#
#   Changelog: not-user-visible
#
# A commit that touches CHANGELOG.md passes only when its patch adds a release
# heading, section heading, or bullet; a whitespace-only edit is not an entry.
# This is intentionally commit-granular: a later release-preparation commit is
# exactly the retrospective reconstruction this gate exists to reject.
set -euo pipefail

script_path=$(readlink -f "$0")
cd "$(dirname "$0")/.."

usage() {
    echo "usage: $0 [<base-release-tag>] | $0 --selftest" >&2
}

selftest() {
    local tmp repo rc
    tmp=$(mktemp -d /tmp/dg-changelog-gate-test.XXXXXX)
    trap 'rm -rf -- "$tmp"' RETURN
    repo="$tmp/repo"
    mkdir -p "$repo/scripts"
    cp "$script_path" "$repo/scripts/check-changelog-contemporaneity.sh"
    chmod +x "$repo/scripts/check-changelog-contemporaneity.sh"
    cd "$repo"
    git init -q
    git config user.name test
    git config user.email test@example.invalid
    echo base > README.md
    git add README.md scripts/check-changelog-contemporaneity.sh
    git commit -q -m 'test base'
    git tag v0.1.0

    echo code > code.txt
    git add code.txt
    git commit -q -m 'fix: unmarked code change'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/unmarked.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: unmarked code commit passed' >&2; return 1; }
    grep -q 'missing same-commit changelog evidence' "$tmp/unmarked.out" || {
        echo 'selftest FAIL: unmarked failure text missing' >&2
        cat "$tmp/unmarked.out" >&2
        return 1
    }

    git reset -q --hard v0.1.0
    printf '# Changelog\n\n- Test-visible fix.\n' > CHANGELOG.md
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: documented code change'
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/documented.out" 2>&1 || {
        echo 'selftest FAIL: same-commit changelog entry rejected' >&2
        cat "$tmp/documented.out" >&2
        return 1
    }

    echo chore > chore.txt
    git add chore.txt
    git commit -q -m 'chore: internal cleanup' -m 'Changelog: not-user-visible'
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/trailer.out" 2>&1 || {
        echo 'selftest FAIL: explicit not-user-visible trailer rejected' >&2
        cat "$tmp/trailer.out" >&2
        return 1
    }

    echo bad > bad.txt
    git add bad.txt
    git commit -q -m 'fix: malformed exemption trailer' -m 'Changelog: not-user-visible extra'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/badtrailer.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: malformed exemption trailer passed' >&2; return 1; }
    git reset -q --hard HEAD~1

    printf '\n' >> CHANGELOG.md
    git add CHANGELOG.md
    git commit -q -m 'docs: whitespace-only changelog edit'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/whitespace.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: whitespace-only changelog edit passed' >&2; return 1; }

    mkdir "$tmp/notag"
    cd "$tmp/notag"
    git init -q
    git config user.name test
    git config user.email test@example.invalid
    mkdir scripts
    cp "$script_path" scripts/check-changelog-contemporaneity.sh
    chmod +x scripts/check-changelog-contemporaneity.sh
    echo x > x
    git add .
    git commit -q -m initial
    set +e
    ./scripts/check-changelog-contemporaneity.sh >"$tmp/notag.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: repository without a release tag passed' >&2; return 1; }

    echo 'changelog contemporaneity selftest PASS'
}

require_trailer_re='^Changelog: not-user-visible$'

check_repo() {
    local base=$1 commit subject touched meaningful trailer failures=0 count=0
    git rev-parse --verify --quiet "$base^{commit}" >/dev/null || {
        echo "FAIL: base release tag/commit not found: $base" >&2
        return 1
    }
    git merge-base --is-ancestor "$base" HEAD || {
        echo "FAIL: base $base is not an ancestor of HEAD" >&2
        return 1
    }

    while IFS= read -r commit; do
        [ -n "$commit" ] || continue
        count=$((count + 1))
        touched=0
        meaningful=0
        trailer=0
        if git diff-tree --no-commit-id --name-only -r "$commit" | grep -qx 'CHANGELOG.md'; then
            touched=1
            if git show --format= --unified=0 "$commit" -- CHANGELOG.md \
                | grep -Eq '^\+(## \[|### |- )'; then
                meaningful=1
            fi
        fi
        if git log -1 --format=%B "$commit" | grep -Eq "$require_trailer_re"; then
            trailer=1
        fi
        if [ "$meaningful" = 0 ] && [ "$trailer" = 0 ]; then
            failures=$((failures + 1))
            subject=$(git log -1 --format='%h %s' "$commit")
            echo "FAIL: $subject missing same-commit changelog evidence" >&2
            if [ "$touched" = 1 ]; then
                echo "  CHANGELOG.md was touched, but no release heading, section heading, or bullet was added." >&2
            else
                echo "  Add the user-visible changelog entry in this commit, or add trailer: Changelog: not-user-visible" >&2
            fi
        fi
    done < <(git rev-list --no-merges --reverse "$base..HEAD")

    if [ "$failures" -ne 0 ]; then
        echo "FAIL: $failures commit(s) since $base reconstructed or omitted changelog evidence" >&2
        return 1
    fi
    echo "OK: $count commit(s) since $base carry same-commit changelog evidence or explicit not-user-visible trailers"
}

case "${1:-}" in
    --selftest) selftest ;;
    -h|--help) usage ;;
    *)
        [ $# -le 1 ] || { usage; exit 2; }
        base=${1:-}
        if [ -z "$base" ]; then
            base=$(git tag --merged HEAD --sort=-v:refname \
                | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -1 || true)
            [ -n "$base" ] || {
                echo 'FAIL: no release tag v<major>.<minor>.<patch> is merged in HEAD; pass one explicitly' >&2
                exit 1
            }
        fi
        check_repo "$base"
        ;;
esac
