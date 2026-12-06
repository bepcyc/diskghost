#!/usr/bin/env bash
# Changelog contemporaneity gate. Every commit after the newest release tag
# must either carry its changelog entry in the same commit or explicitly declare
# that it is not user-visible with the exact Git trailer:
#
#   Changelog: not-user-visible
#
# The checker is commit-granular: a later release-preparation commit is exactly
# the retrospective reconstruction this gate exists to reject. The Python
# implementation uses real Git trailer parsing, validates the section in which
# the changelog entry landed, and uses git --remerge-diff so conflict-resolution
# content in a merge commit cannot bypass the rule.
set -euo pipefail

script_path=$(readlink -f "$0")
script_dir=$(dirname "$script_path")
python_gate="$script_dir/check_changelog_contemporaneity.py"
cd "$script_dir/.."

usage() {
    echo "usage: $0 [<base-release-tag>] | $0 --selftest" >&2
}

copy_gate() {
    local dest=$1
    mkdir -p "$dest/scripts"
    cp "$script_path" "$dest/scripts/check-changelog-contemporaneity.sh"
    cp "$python_gate" "$dest/scripts/check_changelog_contemporaneity.py"
    chmod +x "$dest/scripts/check-changelog-contemporaneity.sh" "$dest/scripts/check_changelog_contemporaneity.py"
}

setup_repo() {
    local dest=$1
    mkdir -p "$dest"
    copy_gate "$dest"
    cd "$dest"
    git init -q -b main
    git config user.name test
    git config user.email test@example.invalid
    echo base > README.md
    cat > CHANGELOG.md <<'EOF'
# Changelog

## [Unreleased]

## [0.1.0] - 2026-01-01

### Fixed

- Existing release bullet.
EOF
    git add README.md CHANGELOG.md scripts/check-changelog-contemporaneity.sh scripts/check_changelog_contemporaneity.py
    git commit -q -m 'test base'
    git tag v0.1.0
}

selftest() {
    local tmp rc
    tmp=$(mktemp -d /tmp/dg-changelog-gate-test.XXXXXX)
    trap 'rm -rf -- "$tmp"' RETURN

    insert_after_unreleased() {
        python3 - "$1" <<'PYINSERT'
from pathlib import Path
import sys
p = Path("CHANGELOG.md")
text = p.read_text()
needle = "## [Unreleased]\n"
assert needle in text
p.write_text(text.replace(needle, needle + "\n" + sys.argv[1] + "\n", 1))
PYINSERT
    }

    # 1. An undocumented commit must fail.
    setup_repo "$tmp/unmarked"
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

    # 2. A bullet/section added under Unreleased in the same commit passes.
    setup_repo "$tmp/documented"
    insert_after_unreleased $'### Fixed\n\n- Test-visible fix.'
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: documented code change'
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/documented.out" 2>&1 || {
        echo 'selftest FAIL: same-commit Unreleased entry rejected' >&2
        cat "$tmp/documented.out" >&2
        return 1
    }

    # 3. An exact, real Git trailer passes.
    setup_repo "$tmp/trailer"
    echo chore > chore.txt
    git add chore.txt
    git commit -q -m 'chore: internal cleanup' -m 'Changelog: not-user-visible'
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/trailer.out" 2>&1 || {
        echo 'selftest FAIL: exact Git trailer rejected' >&2
        cat "$tmp/trailer.out" >&2
        return 1
    }

    # 4. A malformed value is not the exact exemption.
    setup_repo "$tmp/badtrailer"
    echo bad > bad.txt
    git add bad.txt
    git commit -q -m 'fix: malformed exemption trailer' -m 'Changelog: not-user-visible extra'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/badtrailer.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: malformed exemption trailer passed' >&2; return 1; }

    # 5. A lookalike line outside the final Git trailer block is not a trailer.
    setup_repo "$tmp/disjointtrailer"
    echo bad > bad.txt
    git add bad.txt
    git commit -q -m 'fix: disjoint exemption lookalike' -m 'Changelog: not-user-visible' -m 'Co-Authored-By: Test <test@example.invalid>'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/disjointtrailer.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: disjoint trailer lookalike passed' >&2; return 1; }

    # 6. A whitespace-only changelog edit is not an entry.
    setup_repo "$tmp/whitespace"
    printf '\n' >> CHANGELOG.md
    git add CHANGELOG.md
    git commit -q -m 'docs: whitespace-only changelog edit'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/whitespace.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: whitespace-only changelog edit passed' >&2; return 1; }

    # 7. A bare subsection heading under Unreleased is structure, not a
    # user-visible entry; it must not satisfy the gate without a bullet.
    setup_repo "$tmp/headingonlyunreleased"
    insert_after_unreleased $'### Fixed'
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: heading-only unreleased abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/headingonlyunreleased.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: heading-only Unreleased edit passed' >&2; return 1; }

    # 8. Extending an existing Unreleased bullet in the same commit is real
    # evidence even when the patch adds continuation lines rather than a new
    # bullet; random unstructured prose is not.
    setup_repo "$tmp/continuationevidence"
    insert_after_unreleased $'### Fixed

- Existing unreleased bullet.'
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: initial documented change'
    sed -i '/^- Existing unreleased bullet\.$/a\  Same-commit continuation evidence.' CHANGELOG.md
    echo more-code > more-code.txt
    git add CHANGELOG.md more-code.txt
    git commit -q -m 'fix: extend documented change'
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/continuationevidence.out" 2>&1 || {
        echo 'selftest FAIL: bullet continuation evidence rejected' >&2
        cat "$tmp/continuationevidence.out" >&2
        return 1
    }

    setup_repo "$tmp/unstructuredprose"
    insert_after_unreleased 'Random unstructured prose.'
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: unstructured prose abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/unstructuredprose.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: unstructured prose passed' >&2; return 1; }

    # 9. A bullet added to an old release section does not count for a new fix.
    setup_repo "$tmp/oldsection"
    sed -i '/^- Existing release bullet\.$/a- Retroactively edited old bullet.' CHANGELOG.md
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: wrong changelog section'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/oldsection.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: bullet in old release section passed' >&2; return 1; }

    # 10. Misplaced structure is not evidence: a duplicate Unreleased section
    # or a release heading inserted inside an old release must not reuse old
    # bullets as proof of a new entry.
    setup_repo "$tmp/duplicateunreleased"
    printf '\n## [Unreleased]\n\n### Fixed\n\n- Bottom duplicate entry.\n' >> CHANGELOG.md
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: duplicate unreleased abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/duplicateunreleased.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: duplicate Unreleased passed' >&2; return 1; }

    setup_repo "$tmp/misplacedrelease"
    sed -i '/^### Fixed$/i## [0.2.0] - 2026-01-02' CHANGELOG.md
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: misplaced release heading abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/misplacedrelease.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: misplaced release heading passed' >&2; return 1; }

    # 12. Release preparation passes when the same patch adds a semantic release
    # heading and structured content beneath that exact heading.
    setup_repo "$tmp/releaseprep"
    insert_after_unreleased $'## [0.2.0] - 2026-01-02\n\n### Fixed\n\n- Prepared release entry.'
    echo release > release.txt
    git add CHANGELOG.md release.txt
    git commit -q -m 'chore(release): prepare v0.2.0'
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/releaseprep.out" 2>&1 || {
        echo 'selftest FAIL: coherent release-section entry rejected' >&2
        cat "$tmp/releaseprep.out" >&2
        return 1
    }

    # 13. Real release preparation may add only the semantic heading above
    # already-written Unreleased entries; the resulting section must be
    # coherent in the postimage.
    setup_repo "$tmp/headingonlyrelease"
    insert_after_unreleased $'### Fixed\n\n- Entry written with the fix.'
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: documented before release preparation'
    insert_after_unreleased $'## [0.2.0] - 2026-01-02'
    echo release > release.txt
    git add CHANGELOG.md release.txt
    git commit -q -m 'chore(release): prepare v0.2.0'
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/headingonlyrelease.out" 2>&1 || {
        echo 'selftest FAIL: heading-only coherent release preparation rejected' >&2
        cat "$tmp/headingonlyrelease.out" >&2
        return 1
    }

    # 14. An empty semantic heading is not evidence.
    setup_repo "$tmp/emptyreleaseheading"
    insert_after_unreleased $'## [0.2.0] - 2026-01-02'
    echo release > release.txt
    git add CHANGELOG.md release.txt
    git commit -q -m 'chore(release): empty heading abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/emptyreleaseheading.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: empty release heading passed' >&2; return 1; }

    # 15. A clean merge introduces no extra content; the merged branch commits
    # are checked individually, so the merge itself need not repeat evidence.
    setup_repo "$tmp/cleanmerge"
    git checkout -q -b side
    insert_after_unreleased $'### Fixed\n\n- Side branch fix.'
    echo side-code > side.txt
    git add CHANGELOG.md side.txt
    git commit -q -m 'fix: documented side branch change'
    git checkout -q main
    echo main-chore > main.txt
    git add main.txt
    git commit -q -m 'chore: main cleanup' -m 'Changelog: not-user-visible'
    git merge -q --no-edit side
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/cleanmerge.out" 2>&1 || {
        echo 'selftest FAIL: clean merge rejected' >&2
        cat "$tmp/cleanmerge.out" >&2
        return 1
    }

    # 16. Manual/conflict-resolution content in a merge is real content and
    # cannot hide behind --no-merges or the branch commits.
    setup_repo "$tmp/evilmerge"
    echo base > conflict.txt
    git add conflict.txt
    git commit -q -m 'chore: seed conflict' -m 'Changelog: not-user-visible'
    git checkout -q -b side
    echo side > conflict.txt
    git add conflict.txt
    git commit -q -m 'chore: side conflict' -m 'Changelog: not-user-visible'
    git checkout -q main
    echo main > conflict.txt
    git add conflict.txt
    git commit -q -m 'chore: main conflict' -m 'Changelog: not-user-visible'
    git merge side >/dev/null 2>&1 || true
    echo manually-resolved-extra-content > conflict.txt
    git add conflict.txt
    git commit -q --no-edit
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/evilmerge.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: evil merge content passed' >&2; return 1; }
    grep -q 'merge conflict-resolution/manual content' "$tmp/evilmerge.out" || {
        echo 'selftest FAIL: evil merge explanation missing' >&2
        cat "$tmp/evilmerge.out" >&2
        return 1
    }

    # 17. Octopus merges fail closed when not explicitly exempt because Git
    # cannot produce a remerge diff for them and silent manual content is worse
    # than rejecting a rare merge shape.
    setup_repo "$tmp/octopusmerge"
    git checkout -q -b side-one
    echo one > one.txt
    git add one.txt
    git commit -q -m 'chore: first octopus side' -m 'Changelog: not-user-visible'
    git checkout -q main
    git checkout -q -b side-two
    echo two > two.txt
    git add two.txt
    git commit -q -m 'chore: second octopus side' -m 'Changelog: not-user-visible'
    git checkout -q main
    echo main-independent > main-octopus.txt
    git add main-octopus.txt
    git commit -q -m 'chore: independent main octopus change' -m 'Changelog: not-user-visible'
    git merge -q --no-edit side-one side-two
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/octopusmerge.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: octopus merge passed' >&2; return 1; }
    grep -q 'octopus merge' "$tmp/octopusmerge.out" || {
        echo 'selftest FAIL: octopus merge explanation missing' >&2
        cat "$tmp/octopusmerge.out" >&2
        return 1
    }

    # 18. An empty bullet is formatting debris, not a changelog entry, even
    # when it has one or more spaces after the dash.
    setup_repo "$tmp/emptybullet"
    insert_after_unreleased $'### Fixed\n\n-   '
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: empty bullet abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/emptybullet.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: empty bullet passed' >&2; return 1; }

    # 19. A full-file rewrite cannot launder an existing bullet into fresh
    # evidence. Added lines beginning with +++ are diff payload, not file
    # headers; the old-release bullet must remain outside Unreleased.
    setup_repo "$tmp/plusplusrewrite"
    python3 - <<'PYREWRITE'
from pathlib import Path
plus = "\n".join(f"+++payload{i}" for i in range(1, 8))
Path("CHANGELOG.md").write_text(f"""# Changelog

{plus}

## [Unreleased]

### Fixed

## [0.1.0] - 2026-01-01

### Fixed

- Existing release bullet.
""")
PYREWRITE
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: plus-payload rewrite abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/plusplusrewrite.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: plus-payload rewrite passed' >&2; cat "$tmp/plusplusrewrite.out" >&2; return 1; }

    # Positive control for the same rewrite shape: a genuinely new substantive
    # bullet after +++ payload lines is still recognized at the correct line.
    setup_repo "$tmp/plusplusvalid"
    python3 - <<'PYREWRITE'
from pathlib import Path
plus = "\n".join(f"+++payload{i}" for i in range(1, 8))
Path("CHANGELOG.md").write_text(f"""# Changelog

{plus}

## [Unreleased]

### Fixed

- New substantive entry.

## [0.1.0] - 2026-01-01

### Fixed

- Existing release bullet.
""")
PYREWRITE
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: plus-payload rewrite with entry'
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/plusplusvalid.out" 2>&1 || {
        echo 'selftest FAIL: valid plus-payload rewrite rejected' >&2
        cat "$tmp/plusplusvalid.out" >&2
        return 1
    }

    # 20. Moving or rewriting an already documented bullet is churn, not a
    # same-commit entry for a new code change.
    setup_repo "$tmp/reusedbullet"
    insert_after_unreleased $'### Fixed\n\n- Already documented bullet.'
    echo initial-code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: initially documented change'
    python3 - <<'PYCHURN'
from pathlib import Path
p = Path("CHANGELOG.md")
text = p.read_text()
line = "- Already documented bullet.\n"
assert line in text
text = text.replace(line, "", 1)
marker = "## [0.1.0] - 2026-01-01"
text = text.replace(marker, line + "\n" + marker, 1)
p.write_text(text)
PYCHURN
    echo more-code > more-code.txt
    git add CHANGELOG.md more-code.txt
    git commit -q -m 'fix: reused bullet churn abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/reusedbullet.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: reused existing bullet passed' >&2; cat "$tmp/reusedbullet.out" >&2; return 1; }

    # 21. A single bottom Unreleased is still misplaced: the canonical first
    # release heading must be Unreleased.
    setup_repo "$tmp/bottomunreleased"
    python3 - <<'PYBOTTOM'
from pathlib import Path
Path("CHANGELOG.md").write_text("""# Changelog

## [0.1.0] - 2026-01-01

### Fixed

- Existing release bullet.

## [Unreleased]

### Fixed

- Bottom misplaced entry.
""")
PYBOTTOM
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: bottom unreleased abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/bottomunreleased.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: bottom Unreleased passed' >&2; return 1; }

    # 22. Release preparation may reuse bullets that were already documented in
    # Unreleased, but it may not copy or move bullets out of an old release.
    setup_repo "$tmp/copiedreleasebullet"
    python3 - <<'PYCOPY'
from pathlib import Path
Path("CHANGELOG.md").write_text("""# Changelog

## [Unreleased]

## [0.2.0] - 2026-02-02

### Fixed

- Existing release bullet.

## [0.1.0] - 2026-01-01

### Fixed

- Existing release bullet.
""")
PYCOPY
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: copied old release bullet abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/copiedreleasebullet.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: copied old release bullet passed' >&2; cat "$tmp/copiedreleasebullet.out" >&2; return 1; }

    setup_repo "$tmp/movedreleasebullet"
    python3 - <<'PYMOVE'
from pathlib import Path
Path("CHANGELOG.md").write_text("""# Changelog

## [Unreleased]

## [0.2.0] - 2026-02-02

### Fixed

- Existing release bullet.

## [0.1.0] - 2026-01-01

### Fixed
""")
PYMOVE
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: moved old release bullet abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/movedreleasebullet.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: moved old release bullet passed' >&2; cat "$tmp/movedreleasebullet.out" >&2; return 1; }

    # 23. Retitling or re-dating an existing release heading is changelog
    # churn, not a new release section.
    setup_repo "$tmp/retitledrelease"
    sed -i 's/^## \[0\.1\.0\] - 2026-01-01$/## [0.1.0] - 2026-02-02/' CHANGELOG.md
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: retitled release abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/retitledrelease.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: retitled release passed' >&2; cat "$tmp/retitledrelease.out" >&2; return 1; }

    # 24. Markdown-invisible or non-rendered bullets are not entries: fenced
    # code, HTML comments, and four-space indented code must all fail closed.
    setup_repo "$tmp/fencedbullet"
    insert_after_unreleased $'### Fixed\n\n```\n- Fake fenced entry.\n```'
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: fenced bullet abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/fencedbullet.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: fenced bullet passed' >&2; cat "$tmp/fencedbullet.out" >&2; return 1; }

    setup_repo "$tmp/commentbullet"
    insert_after_unreleased $'### Fixed\n\n<!--\n- Fake commented entry.\n-->'
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: comment bullet abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/commentbullet.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: commented bullet passed' >&2; cat "$tmp/commentbullet.out" >&2; return 1; }

    setup_repo "$tmp/indentedbullet"
    insert_after_unreleased $'### Fixed\n\n    - Fake indented-code entry.'
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: indented bullet abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/indentedbullet.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: indented-code bullet passed' >&2; cat "$tmp/indentedbullet.out" >&2; return 1; }

    # 25. Every subsection in a new release is validated, not only the first:
    # a copied old-release bullet cannot hide behind a genuine first section.
    setup_repo "$tmp/latersubsectioncopy"
    python3 - <<'PYLATER'
from pathlib import Path
Path("CHANGELOG.md").write_text("""# Changelog

## [Unreleased]

## [0.2.0] - 2026-02-02

### Fixed

- New substantive entry.

### Upgrade impact

- Existing release bullet.

## [0.1.0] - 2026-01-01

### Fixed

- Existing release bullet.
""")
PYLATER
    echo code > code.txt
    git add CHANGELOG.md code.txt
    git commit -q -m 'fix: later subsection copy abuse'
    set +e
    ./scripts/check-changelog-contemporaneity.sh v0.1.0 >"$tmp/latersubsectioncopy.out" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo 'selftest FAIL: later-subsection copied bullet passed' >&2; cat "$tmp/latersubsectioncopy.out" >&2; return 1; }

    # 26. Without any release tag the base is ambiguous and must fail closed.
    mkdir "$tmp/notag"
    copy_gate "$tmp/notag"
    cd "$tmp/notag"
    git init -q -b main
    git config user.name test
    git config user.email test@example.invalid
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

case "${1:-}" in
    --selftest) selftest ;;
    -h|--help) usage ;;
    *)
        [ $# -le 1 ] || { usage; exit 2; }
        [ -f "$python_gate" ] || {
            echo "FAIL: missing Python checker $python_gate" >&2
            exit 1
        }
        exec python3 "$python_gate" "$@"
        ;;
esac
