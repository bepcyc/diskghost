#!/usr/bin/env python3
"""Commit-granular changelog contemporaneity checker.

Every commit after the newest release tag must prove its user-visible changelog
entry in the same commit, or carry the exact Git trailer:

    Changelog: not-user-visible

The checker deliberately uses real Git trailer parsing, validates where an
added changelog line landed, and inspects merge-commit conflict-resolution
content with --remerge-diff so an "evil merge" cannot bypass the gate.
"""
from __future__ import annotations

import re
import subprocess
import sys

CHANGELOG = "CHANGELOG.md"
EXEMPT_KEY = "Changelog"
EXEMPT_VALUE = "not-user-visible"


def git(args: list[str], *, input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", *args],
        input=input_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr)


def real_exemption_trailer(commit: str) -> bool:
    body = git(["log", "-1", "--format=%B", commit]).stdout
    parsed = git(["interpret-trailers", "--parse"], input_text=body).stdout
    for line in parsed.splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip() == EXEMPT_KEY and value.strip() == EXEMPT_VALUE:
            return True
    return False


def added_lines(diff: str) -> list[tuple[int, str]]:
    """Return (postimage line number, text) for every added line in a unified diff."""
    out: list[tuple[int, str]] = []
    new_line: int | None = None
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
    for line in diff.splitlines():
        if line.startswith("@@"):
            match = hunk_re.match(line)
            new_line = int(match.group(1)) if match else None
            continue
        if line.startswith("+++") or line.startswith("---"):
            continue
        if new_line is None:
            continue
        if line.startswith("+"):
            out.append((new_line, line[1:]))
            new_line += 1
        elif line.startswith("-"):
            continue
        elif line.startswith("\\"):
            continue
        else:
            new_line += 1
    return out


def release_heading(line: str) -> str | None:
    match = re.match(r"^## \[([^\]]+)\]", line)
    return match.group(1) if match else None


def significant_kind(line: str) -> str | None:
    if release_heading(line) is not None:
        return "release-heading"
    if line.startswith("### "):
        return "section-heading"
    if line.startswith("- "):
        return "bullet"
    return None


def heading_sections(lines: list[str]) -> list[tuple[int, str]]:
    return [(idx, title) for idx, line in enumerate(lines, 1) if (title := release_heading(line)) is not None]


def containing_heading(headings: list[tuple[int, str]], line_no: int) -> str | None:
    containing = None
    for heading_line, title in headings:
        if heading_line < line_no:
            containing = title
        else:
            break
    return containing


def bullet_content_line(lines: list[str], line_no: int) -> bool:
    """True when a postimage line is a bullet or a continuation inside a bullet block."""
    if line_no < 1 or line_no > len(lines):
        return False
    text = lines[line_no - 1]
    if not text.strip():
        return False
    stripped = text.lstrip()
    if stripped.startswith("- "):
        return True
    if not text.startswith((" ", "\t")):
        return False
    for previous in range(line_no - 2, -1, -1):
        candidate = lines[previous]
        if not candidate.strip():
            return False
        candidate_stripped = candidate.lstrip()
        if candidate_stripped.startswith("- "):
            return True
        if candidate.startswith("##") or candidate.startswith("###"):
            return False
        if not candidate.startswith((" ", "\t")):
            return False
    return False


def meaningful_changelog_evidence(commit: str, diff: str) -> bool:
    """True when the patch adds evidence in Unreleased or in a coherent release section.

    A bullet dropped into an old release, the file bottom, or another unrelated
    part of CHANGELOG.md is not evidence for this commit. Release preparation is
    allowed when the patch adds a semantic release heading and the resulting
    postimage section is coherent beneath that exact heading.
    """
    additions = [(no, text) for no, text in added_lines(diff) if text.strip()]
    if not additions:
        return False
    shown = git(["show", f"{commit}:{CHANGELOG}"], check=False)
    if shown.returncode != 0:
        return False
    postimage = shown.stdout.splitlines()
    headings = heading_sections(postimage)
    unreleased_positions = [idx for idx, (_, title) in enumerate(headings) if title == "Unreleased"]
    if len(unreleased_positions) != 1:
        return False
    unreleased_idx = unreleased_positions[0]
    unreleased_line = headings[unreleased_idx][0]
    unreleased_end = headings[unreleased_idx + 1][0] if unreleased_idx + 1 < len(headings) else len(postimage) + 1

    for line_no, text in additions:
        if unreleased_line < line_no < unreleased_end and bullet_content_line(postimage, line_no):
            return True

    added_release_headings = [
        (line_no, release_heading(text))
        for line_no, text in additions
        if significant_kind(text) == "release-heading" and re.fullmatch(r"\d+\.\d+\.\d+", release_heading(text) or "")
    ]
    for heading_line, title in added_release_headings:
        assert title is not None
        next_heading_line = headings[unreleased_idx + 1][0] if unreleased_idx + 1 < len(headings) else None
        if heading_line != next_heading_line:
            continue
        # Release preparation often inserts only the new heading above entries
        # that already existed under Unreleased. That is valid evidence when the
        # resulting postimage section is coherent; an empty or misplaced heading
        # is not. The content need not be textually added by this patch because
        # moving a section heading is represented only as the heading addition.
        section_has_heading = False
        section_has_bullet = False
        for post_line in postimage[heading_line:]:
            if release_heading(post_line) is not None:
                break
            if post_line.startswith("### "):
                section_has_heading = True
            elif post_line.startswith("- "):
                section_has_bullet = True
        if section_has_heading and section_has_bullet:
            return True
    return False


def commit_parents(commit: str) -> list[str]:
    line = git(["rev-list", "--parents", "-n", "1", commit]).stdout.strip()
    return line.split()[1:]


def merge_manual_diff(commit: str, pathspec: str | None = None) -> str:
    args = ["show", "--remerge-diff", "--format=", "--unified=0", commit]
    if pathspec:
        args.extend(["--", pathspec])
    proc = git(args, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            "git show --remerge-diff is unavailable or failed; refusing to guess merge content: "
            + proc.stderr.strip()
        )
    return proc.stdout


def check_repo(base: str) -> int:
    if git(["rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"], check=False).returncode != 0:
        fail(f"base release tag/commit not found: {base}")
        return 1
    if git(["merge-base", "--is-ancestor", base, "HEAD"], check=False).returncode != 0:
        fail(f"base {base} is not an ancestor of HEAD")
        return 1

    revs = git(["rev-list", "--reverse", f"{base}..HEAD"]).stdout.splitlines()
    failures = 0
    checked = 0
    evidenced = 0
    clean_merges = 0
    for commit in revs:
        checked += 1
        parents = commit_parents(commit)
        is_merge = len(parents) > 1
        diff = ""
        touched = False
        subject = git(["log", "-1", "--format=%h %s", commit]).stdout.strip()
        if len(parents) > 2 and not real_exemption_trailer(commit):
            failures += 1
            fail(f"{subject} is an octopus merge; --remerge-diff cannot prove whether manual content is present")
            print("  split the merge into two-parent merges, or add exact Git trailer: Changelog: not-user-visible", file=sys.stderr)
            continue
        if is_merge:
            manual = merge_manual_diff(commit)
            if not manual.strip():
                clean_merges += 1
                evidenced += 1
                continue
            diff = merge_manual_diff(commit, CHANGELOG)
            touched = bool(diff.strip())
        else:
            diff = git(["show", "--format=", "--unified=0", commit, "--", CHANGELOG]).stdout
            touched = bool(diff.strip())

        if real_exemption_trailer(commit):
            evidenced += 1
            continue
        if meaningful_changelog_evidence(commit, diff):
            evidenced += 1
            continue

        failures += 1
        fail(f"{subject} missing same-commit changelog evidence")
        if is_merge:
            print("  merge conflict-resolution/manual content is present; clean merges are the only automatic exemption", file=sys.stderr)
        if touched:
            print("  CHANGELOG.md was touched, but no correctly placed Unreleased or matching release-section entry was added", file=sys.stderr)
        else:
            print("  add the user-visible changelog entry in this commit, or add exact Git trailer: Changelog: not-user-visible", file=sys.stderr)

    if failures:
        fail(f"{failures} commit(s) since {base} reconstructed or omitted changelog evidence")
        return 1
    merge_note = f"; {clean_merges} clean merge commit(s) carried no extra content" if clean_merges else ""
    print(f"OK: {evidenced}/{checked} commit(s) since {base} carry same-commit changelog evidence, explicit not-user-visible trailers, or no extra merge content{merge_note}")
    return 0


def newest_release_tag() -> str | None:
    tags = git(["tag", "--merged", "HEAD", "--sort=-v:refname"]).stdout.splitlines()
    for tag in tags:
        if re.fullmatch(r"v\d+\.\d+\.\d+", tag):
            return tag
    return None


def main(argv: list[str]) -> int:
    if len(argv) > 2:
        print("usage: check_changelog_contemporaneity.py [<base-release-tag>]", file=sys.stderr)
        return 2
    base = argv[1] if len(argv) == 2 else newest_release_tag()
    if not base:
        fail("no release tag v<major>.<minor>.<patch> is merged in HEAD; pass one explicitly")
        return 1
    try:
        return check_repo(base)
    except RuntimeError as exc:
        fail(str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
