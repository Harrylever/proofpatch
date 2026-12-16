#!/usr/bin/env python3
"""Check that a pull request description follows .github/pull_request_template.md.

Usage: check_pr_template.py [path/to/pull_request_template.md]

The PR body is read from the PR_BODY environment variable (what the GitHub workflow sets) or from
stdin. Exits 0 when the body matches the template, 1 with a list of problems otherwise.
Standard library only, so CI needs no setup step.
"""
import os
import re
import sys
from itertools import pairwise
from pathlib import Path

HEADING_RE = re.compile(r"^##\s+(.+?)\s*$", re.MULTILINE)
ANY_HEADING_RE = re.compile(r"^#{1,6}\s", re.MULTILINE)
CHECKBOX_RE = re.compile(r"^-\s+\[[ xX]\]\s+(.+?)\s*$", re.MULTILINE)
COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)


def _norm(text: str) -> str:
    return " ".join(text.split()).casefold()


def _sections(body: str) -> list[tuple[str, int, str]]:
    """(title, start offset of the heading, text under it) for each `## ` heading in the body."""
    heads = list(HEADING_RE.finditer(body))
    out = []
    for i, m in enumerate(heads):
        end = len(body)
        nxt = ANY_HEADING_RE.search(body, m.end())
        if nxt is not None:
            end = nxt.start()
        elif i + 1 < len(heads):
            end = heads[i + 1].start()
        out.append((m.group(1).strip(), m.start(), body[m.end():end]))
    return out


def _has_content(text: str) -> bool:
    stripped = COMMENT_RE.sub("", text)
    return any(ch.isalnum() for ch in stripped)


def check(body: str, template: str) -> list[str]:
    """Problems with `body` against `template`; empty list means it matches."""
    if not body or not body.strip():
        return ["PR description is empty"]
    problems: list[str] = []
    expected = [m.group(1).strip() for m in HEADING_RE.finditer(template)]
    sections = _sections(body)
    by_title: dict[str, tuple[int, str]] = {}
    for idx, (title, _, text) in enumerate(sections):
        by_title.setdefault(_norm(title), (idx, text))

    positions = []
    for title in expected:
        if _norm(title) not in by_title:
            problems.append(f'missing heading: "## {title}"')
        else:
            positions.append((title, by_title[_norm(title)][0]))
    for (t1, p1), (t2, p2) in pairwise(positions):
        if p2 < p1:
            problems.append(f'heading out of order: "## {t2}" must come after "## {t1}"')

    # every section except Checklist needs real content (not just the template's HTML comment)
    checklist_title = _norm("Checklist")
    for title in expected:
        if _norm(title) == checklist_title or _norm(title) not in by_title:
            continue
        if not _has_content(by_title[_norm(title)][1]):
            problems.append(f'section is empty: "## {title}"')

    # the Checklist items from the template must all still be there (ticked or not)
    tpl_sections = {_norm(title): text for title, _, text in _sections(template)}
    items = [m.group(1).strip() for m in CHECKBOX_RE.finditer(tpl_sections.get(checklist_title, ""))]
    if items:
        in_body = {_norm(m.group(1)) for m in CHECKBOX_RE.finditer(body)}
        for item in items:
            if _norm(item) not in in_body:
                problems.append(f'missing checklist item: "{item}"')
    return problems


def main(argv: list[str]) -> int:
    template_path = Path(argv[1] if len(argv) > 1 else ".github/pull_request_template.md")
    body = os.environ.get("PR_BODY")
    if body is None:
        body = sys.stdin.read()
    problems = check(body, template_path.read_text())
    if problems:
        print(f"PR description does not match {template_path}:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print(f"PR description matches {template_path}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
