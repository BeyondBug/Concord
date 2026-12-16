"""Score any scanner's SARIF output against the benchmark labels.

    python -m benchmark.score --repo terragoat results.sarif [more.sarif ...] [--json]

Matching: a result is a true positive when its file equals a label's file, its
line falls inside the label's range (with LINE_SLACK lines either side), and
its rule maps to the label's class through benchmark/rulemap.yaml. Each label
can be matched once; further hits on it count as duplicates, not errors.
Reports of the same class at the same file and line can match only one label.

Every result lands in exactly one bucket:
  tp            matches an unmatched true finding
  duplicate     matches a finding that was already matched
  fp            matches a reviewed false alarm, or any alert in a clean repo
  unreviewed    in scope, mapped, but no human has judged it yet
  unmapped      the rule has no class in rulemap.yaml (a mapping gap, shown so it gets fixed)
  unlocated     the result has no file location, so it cannot be compared with labels
  hygiene       the rule is mapped to the class "hygiene": a best-practice check (logging,
                replication, lifecycle) rather than a security exposure, so it is neither
                rewarded nor punished
  out_of_scope  outside the reviewed paths
"""
from __future__ import annotations

import argparse
import json
import posixpath
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlparse

import yaml

HERE = Path(__file__).resolve().parent
LINE_SLACK = 2
HYGIENE = "hygiene"


@dataclass(frozen=True)
class Result:
    tool: str
    rule: str
    file: str
    line: int


@dataclass
class Score:
    repo: str
    kind: str
    buckets: dict[str, list[Result]] = field(default_factory=dict)
    missed: list[dict] = field(default_factory=list)
    by_class: dict[str, Counter] = field(default_factory=dict)

    @property
    def tp(self) -> int:
        return len(self.buckets.get("tp", []))

    @property
    def fp(self) -> int:
        return len(self.buckets.get("fp", []))

    @property
    def fn(self) -> int:
        return len(self.missed)

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None

    def summary(self) -> dict:
        p, r = self.precision, self.recall
        f1 = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
        return {
            "repo": self.repo, "kind": self.kind,
            "tp": self.tp, "fp": self.fp, "fn": self.fn,
            "precision": p, "recall": r, "f1": f1,
            "counts": {k: len(v) for k, v in sorted(self.buckets.items())},
            "by_class": {c: dict(v) for c, v in sorted(self.by_class.items())},
            "missed": [m["id"] for m in self.missed],
        }


def load_repo(name: str) -> dict:
    repos = yaml.safe_load((HERE / "repos.yaml").read_text(encoding="utf-8"))["repos"]
    for r in repos:
        if r["name"] == name:
            return r
    raise SystemExit(f"unknown benchmark repo {name!r}")


def load_rulemap(path: Path | None = None) -> dict[str, dict[str, str]]:
    data = yaml.safe_load((path or HERE / "rulemap.yaml").read_text(encoding="utf-8")) or {}
    return {tool.lower(): {str(k): v for k, v in (rules or {}).items()} for tool, rules in data.items()}


def _has_scheme(uri: str) -> bool:
    """True for file:/x, file:///x, https://x; two or more letters so C:/x stays a path."""
    return re.match(r"^[A-Za-z][A-Za-z0-9+.-]+:", uri) is not None


def _norm(path: str) -> str:
    """One repo-relative form for every path: / separators, dot segments resolved, no leading / or ./."""
    path = posixpath.normpath(path.replace("\\", "/")).lstrip("/")
    return "" if path == "." else path


def _relative(uri: str, repo_root: str | None) -> str:
    """A SARIF URI (percent-encoded) as a path relative to repo_root."""
    path = unquote(urlparse(uri).path) if _has_scheme(uri) else unquote(uri)
    path = path.replace("\\", "/")
    if re.match(r"^/[A-Za-z]:/", path):
        path = path[1:]  # file:///C:/x parses to /C:/x
    path = posixpath.normpath(path)
    if repo_root:
        root = posixpath.normpath(repo_root.replace("\\", "/"))
        if path == root:
            path = ""
        elif path.startswith(root.rstrip("/") + "/"):
            path = path[len(root.rstrip("/")) + 1:]
    if path.startswith("/") or re.match(r"^[A-Za-z]:/", path):
        return ""  # absolute and not under --root: no repo-relative location to score
    return _norm(path)


def _in_scope(path: str, scope: list[str]) -> bool:
    """True when path is a scope entry or inside one; entries are normalised like result paths."""
    if path == ".." or path.startswith("../"):
        return False  # outside the repository, whatever the scope says
    for entry in scope:
        prefix = _norm(entry)  # a plain path: never percent-decoded
        if not prefix or path == prefix or path.startswith(prefix + "/"):
            return True
    return False


def _resolve_base(uri: str, base_id: str | None, bases: dict) -> str:
    """Prefix uri with its uriBaseId chain from run.originalUriBaseIds (SARIF 3.14.14)."""
    seen: set[str] = set()
    while base_id and not _has_scheme(uri):
        if base_id in seen or base_id not in bases:
            break  # unknown or cyclic base: keep what we have, as the spec allows
        seen.add(base_id)
        base = bases[base_id] or {}
        prefix = base.get("uri", "")
        if prefix and not prefix.endswith("/"):
            prefix += "/"
        uri, base_id = prefix + uri, base.get("uriBaseId")
    return uri


def read_sarif(path: Path, repo_root: str | None = None) -> list[Result]:
    """Flatten a SARIF 2.1.0 log into (tool, rule, file, line) results."""
    log = json.loads(path.read_text(encoding="utf-8"))
    if log.get("version") != "2.1.0":
        raise ValueError(f"{path}: not a SARIF 2.1.0 log")
    out = []
    for run in log.get("runs", []):
        tool = run.get("tool", {}).get("driver", {}).get("name", "unknown").lower()
        artifacts = run.get("artifacts", [])
        bases = run.get("originalUriBaseIds", {}) or {}
        for res in run.get("results", []):
            if res.get("kind", "fail") in ("pass", "notApplicable"):
                continue  # not a problem report (SARIF 3.27.9)
            rule = str(res.get("ruleId") or res.get("rule", {}).get("id") or "")
            if not res.get("locations"):
                out.append(Result(tool, rule, "", 0))
                continue
            for loc in res.get("locations", [])[:1]:
                phys = loc.get("physicalLocation", {})
                art = phys.get("artifactLocation", {})
                if art.get("uri") is None and isinstance(art.get("index"), int) \
                        and 0 <= art["index"] < len(artifacts):
                    # SARIF lets a location point into run.artifacts instead of repeating the URI.
                    art = {**artifacts[art["index"]].get("location", {}), **art}
                uri = art.get("uri")
                if not uri:
                    out.append(Result(tool, rule, "", 0))
                    continue
                uri = _resolve_base(uri, art.get("uriBaseId"), bases)
                line = phys.get("region", {}).get("startLine", 1)
                out.append(Result(tool, rule, _relative(uri, repo_root), int(line)))
    return out


def _hits(label: dict, r: Result, cls: str) -> bool:
    return (_norm(label["file"]) == r.file and label["class"] == cls
            and label["start_line"] - LINE_SLACK <= r.line <= label["end_line"] + LINE_SLACK)


def _distance(label: dict, line: int) -> int:
    """0 inside the label's range, else how many lines outside it."""
    return max(label["start_line"] - line, 0, line - label["end_line"])


def _match(candidates: list[tuple[Result, list[dict]]]) -> dict[int, str]:
    """Pair results with labels so that as many labels as possible are covered.

    Maximum bipartite matching by augmenting paths (Kuhn). Each result tries its
    eligible labels closest-first, so distance only breaks ties and never lowers
    the number of covered labels. Returns {candidate index: label id}.
    """
    owner: dict[str, int] = {}  # label id -> candidate index

    def augment(i: int, seen: set[str]) -> bool:
        r, labels = candidates[i]
        for f in sorted(labels, key=lambda f: (_distance(f, r.line), f["start_line"])):
            if f["id"] in seen:
                continue
            seen.add(f["id"])
            if f["id"] not in owner or augment(owner[f["id"]], seen):
                owner[f["id"]] = i
                return True
        return False

    for i in range(len(candidates)):
        augment(i, set())
    return {i: fid for fid, i in owner.items()}


def score(repo: dict, expected: dict, results: list[Result], rulemap: dict) -> Score:
    s = Score(repo=repo["name"], kind=repo["kind"])
    scope = expected.get("scope", [])
    candidates: list[tuple[Result, list[dict]]] = []
    candidate_class: list[str] = []
    candidate_locations: set[tuple[str, int, str]] = set()

    def put(bucket: str, r: Result, cls: str | None = None) -> None:
        s.buckets.setdefault(bucket, []).append(r)
        if cls and bucket in ("tp", "fp", "unreviewed"):
            s.by_class.setdefault(cls, Counter())[bucket] += 1

    for r in sorted(results, key=lambda x: (x.file, x.line, x.tool, x.rule)):
        cls = rulemap.get(r.tool, {}).get(r.rule)
        if cls == HYGIENE:
            put("hygiene", r)
            continue
        if r.file and scope and not _in_scope(r.file, scope):
            put("out_of_scope", r)  # nothing outside the reviewed paths is judged, mapped or not
            continue
        if cls is None:
            put("unmapped", r)  # classify first, even on clean repos or without a location
            continue
        if not r.file:
            put("unlocated", r)
            continue
        if repo["kind"] == "clean":
            put("fp", r, cls)  # any mapped, non-hygiene alert on a clean repo is noise
            continue
        eligible = [f for f in expected["findings"] if _hits(f, r, cls)]
        if eligible:
            location = (r.file, r.line, cls)
            if location in candidate_locations:
                put("duplicate", r)
                continue
            candidate_locations.add(location)
            candidates.append((r, eligible))  # tp or duplicate, decided by the matching below
            candidate_class.append(cls)
        elif any(_hits(x, r, cls) for x in expected["rejected"]):
            put("fp", r, cls)
        else:
            put("unreviewed", r, cls)

    pairs = _match(candidates)
    for i, (r, _) in enumerate(candidates):
        put("tp" if i in pairs else "duplicate", r, candidate_class[i])
    matched = set(pairs.values())
    s.missed = [f for f in expected["findings"] if f["id"] not in matched]
    for f in s.missed:
        s.by_class.setdefault(f["class"], Counter())["fn"] += 1
    return s


def _fmt(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.1%}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True, help="benchmark repo name from repos.yaml")
    ap.add_argument("sarif", nargs="+", type=Path, help="SARIF 2.1.0 files (one or more tools)")
    ap.add_argument("--root", help="absolute path prefix to strip from result URIs")
    ap.add_argument("--json", action="store_true", help="print the summary as JSON")
    ap.add_argument("--fail-on-unreviewed", action="store_true",
                    help="exit 1 when any in-scope result is unreviewed or its rule is unmapped")
    a = ap.parse_args(argv)

    repo = load_repo(a.repo)
    expected_path = HERE / "labels" / f"{a.repo}.json"
    expected = (json.loads(expected_path.read_text(encoding="utf-8")) if expected_path.exists()
                else {"repo": a.repo, "scope": [], "findings": [], "rejected": []})
    results = [r for p in a.sarif for r in read_sarif(p, a.root)]
    s = score(repo, expected, results, load_rulemap())
    summary = s.summary()

    if a.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"{s.repo} ({s.kind}): precision {_fmt(s.precision)}  recall {_fmt(s.recall)}  "
              f"tp {s.tp}  fp {s.fp}  fn {s.fn}")
        print("buckets: " + ", ".join(f"{k} {v}" for k, v in summary["counts"].items()))
    counts = summary["counts"]
    return 1 if a.fail_on_unreviewed and (counts.get("unreviewed") or counts.get("unmapped")) else 0


if __name__ == "__main__":
    sys.exit(main())
