#!/usr/bin/env bash
# Usage: Scripts/reuse-metric.sh [rev]   (default HEAD)
#
# Measures code reuse between the profiles of a revision, without checking it out.
# Lines are non-blank Swift lines under Sources/<target> that do not start with //;
# only library targets count, so the executable interop server is excluded.
#
#   1  share of MLSProfileSlim's code that is shared: S / (S + L), where S is the
#      transitive in-package dependency closure of MLSProfileSlim and L is its own lines.
#   2  engine share of the RFC profile's logic: E / (E + R), where E is MLSGroupEngine
#      plus MLSVocabulary and R is MLSProfileRFC9420. The RFC profile's change against
#      the pre-engine baseline is printed alongside.
#   3  clones: 50-token windows (comments and string contents ignored) of MLSProfileSlim
#      that also occur in another library target. The tokenizer does not model nested block
#      comments, raw strings or string interpolation, so it can only under-report clones.
#      A string literal counts as one placeholder token (its contents are ignored, its
#      presence is not).
set -euo pipefail
cd "$(dirname "$0")/.."
rev="${1:-HEAD}"
git rev-parse --verify --quiet "$rev^{commit}" >/dev/null || {
    echo "unknown revision: $rev" >&2
    exit 1
}
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git archive "$rev" | tar -x -C "$work"

BASELINE=13a8858
python3 - "$work" "$rev" "$BASELINE" <<'PY'
import json, re, subprocess, sys
from pathlib import Path

work, rev, baseline = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
SLIM, RFC, ENGINE, VOCAB = "MLSProfileSlim", "MLSProfileRFC9420", "MLSGroupEngine", "MLSVocabulary"
WINDOW = 50

package = json.loads(
    subprocess.run(
        ["swift", "package", "dump-package"], cwd=work, check=True,
        capture_output=True, text=True).stdout)
libraries = {t["name"]: t for t in package["targets"] if t["type"] == "regular"}
deps = {
    name: [dep for d in t["dependencies"]
           for dep in [(d.get("byName") or d.get("target") or [None])[0]]
           if dep in libraries]
    for name, t in libraries.items()}


def files(target):
    root = work / "Sources" / target
    return sorted(root.rglob("*.swift")) if root.is_dir() else []


def lines(target):
    total = 0
    for path in files(target):
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("//"):
                total += 1
    return total


def closure(root):
    seen, stack = set(), list(deps.get(root, []))
    while stack:
        name = stack.pop()
        if name not in seen:
            seen.add(name)
            stack.extend(deps.get(name, []))
    return seen


def pct(part, whole):
    if whole == 0:
        return "n/a"
    return f"{100 * part / whole:.1f}%"


def tokens(path):
    """(token, line number) pairs, with comments dropped and strings collapsed to one token."""
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(
        r'(?P<block>/\*.*?\*/)|(?P<line>//[^\n]*)'
        r'|(?P<multi>"""(?:\\.|[^\\])*?""")|(?P<string>"(?:\\.|[^"\\\n])*")'
        r'|(?P<word>[A-Za-z_][A-Za-z0-9_]*|\d[\w.]*)|(?P<op>\S)', re.S)
    out = []
    for m in pattern.finditer(text):
        kind = m.lastgroup
        if kind in ("block", "line"):
            continue
        line = text.count("\n", 0, m.start()) + 1
        out.append(("STR" if kind in ("multi", "string") else m.group(), line))
    return out


def windows(target):
    for path in files(target):
        toks = tokens(path)
        for i in range(len(toks) - WINDOW + 1):
            yield path, i, tuple(t for t, _ in toks[i:i + WINDOW]), toks


print(f"reuse metrics at {rev}")

# 1
if SLIM in libraries:
    shared = closure(SLIM)
    s = sum(lines(t) for t in shared)
    l = lines(SLIM)
    print(f"1. Slim shares {pct(s, s + l)} of its code  (S = {s:,} lines across "
          f"{len(shared)} targets, L = {l:,})")
else:
    print("1. n/a (no MLSProfileSlim)")

# 2
e = lines(ENGINE) + lines(VOCAB)
r = lines(RFC)
print(f"2. engine share of RFC logic {pct(e, e + r)}  (E = {e:,}, R = {r:,})")
stat = subprocess.run(
    ["git", "diff", "--shortstat", f"{baseline}...{rev}", "--", f"Sources/{RFC}"],
    capture_output=True, text=True)
print(f"   RFC profile vs {baseline}: {stat.stdout.strip() or stat.stderr.strip() or 'no change'}")

# 3
if SLIM in libraries:
    others = set()
    for name in libraries:
        if name != SLIM:
            for _, _, window, _ in windows(name):
                others.add(window)
    clone_lines, clones, last_end = set(), 0, {}
    for path, i, window, toks in windows(SLIM):
        if window not in others:
            continue
        if i > last_end.get(path, -2) + 1:
            clones += 1
        last_end[path] = i + WINDOW - 1
        clone_lines.update((path, n) for _, n in toks[i:i + WINDOW])
    print(f"3. clones: {clones} regions, {len(clone_lines)} distinct Slim lines "
          f"duplicated from other targets")
else:
    print("3. n/a (no MLSProfileSlim)")
PY
