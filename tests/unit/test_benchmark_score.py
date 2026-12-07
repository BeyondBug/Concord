"""Issue #54: the benchmark scorer buckets every result exactly once."""
import json
import re
from pathlib import Path

import jsonschema
import pytest
import yaml

from benchmark.score import Result, read_sarif, score

ROOT = Path(__file__).resolve().parents[2] / "benchmark"
VULN = {"name": "demo", "kind": "vulnerable"}
CLEAN = {"name": "clean-demo", "kind": "clean"}
RULEMAP = {"checkov": {"CKV_1": "s3-public-acl", "CKV_2": "iam-wildcard"}}
LABELS = {
    "repo": "demo",
    "scope": ["infra/"],
    "findings": [
        {"id": "DEMO-001", "class": "s3-public-acl", "file": "infra/s3.tf",
         "start_line": 10, "end_line": 14, "severity": "HIGH", "why": "bucket ACL is public-read"},
        {"id": "DEMO-002", "class": "iam-wildcard", "file": "infra/iam.tf",
         "start_line": 3, "end_line": 8, "severity": "CRITICAL", "why": "policy allows * on *"},
    ],
    "rejected": [
        {"class": "s3-public-acl", "file": "infra/site.tf", "start_line": 1, "end_line": 5,
         "reason": "static website bucket that is meant to be public"},
    ],
}


def r(rule, file, line, tool="checkov"):
    return Result(tool, rule, file, line)


def test_every_bucket():
    s = score(VULN, LABELS, [
        r("CKV_1", "infra/s3.tf", 12),       # tp
        r("CKV_1", "infra/s3.tf", 16),       # duplicate (end_line + 2 slack)
        r("CKV_1", "infra/site.tf", 2),      # fp: reviewed false alarm
        r("CKV_1", "infra/other.tf", 1),     # unreviewed
        r("CKV_9", "infra/s3.tf", 12),       # unmapped rule
        r("CKV_1", "app/s3.tf", 12),         # out of scope
    ], RULEMAP)
    counts = s.summary()["counts"]
    assert counts == {"tp": 1, "duplicate": 1, "fp": 1, "unreviewed": 1,
                      "unmapped": 1, "out_of_scope": 1}
    assert s.summary()["missed"] == ["DEMO-002"]
    assert (s.precision, s.recall) == (0.5, 0.5)


def test_class_and_line_must_both_match():
    s = score(VULN, LABELS, [
        r("CKV_2", "infra/s3.tf", 12),       # right place, wrong class
        r("CKV_1", "infra/s3.tf", 17),       # right class, 3 lines past the range
    ], RULEMAP)
    assert s.tp == 0 and s.summary()["counts"]["unreviewed"] == 2


def test_any_mapped_alert_on_a_clean_repo_is_a_false_positive():
    s = score(CLEAN, {"repo": "clean-demo", "scope": [], "findings": [], "rejected": []},
              [r("CKV_1", "main.tf", 4), r("UNKNOWN", "main.tf", 9)], RULEMAP)
    assert s.fp == 1 and s.summary()["counts"]["unmapped"] == 1
    assert s.precision == 0.0 and s.recall is None


def test_no_results_means_zero_recall_not_a_crash():
    s = score(VULN, LABELS, [], RULEMAP)
    assert s.recall == 0.0 and s.precision is None and s.summary()["f1"] is None


def test_read_sarif_normalises_paths(tmp_path):
    log = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Checkov"}}, "results": [
        {"ruleId": "CKV_1", "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "file:///work/repo/infra/s3.tf"}, "region": {"startLine": 11}}}]},
        {"ruleId": "CKV_2", "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "./infra/iam.tf"}, "region": {"startLine": 4}}}]},
        {"ruleId": "CKV_3", "locations": []},
    ]}]}
    p = tmp_path / "out.sarif"
    p.write_text(json.dumps(log))
    assert read_sarif(p, "/work/repo") == [
        Result("checkov", "CKV_1", "infra/s3.tf", 11),
        Result("checkov", "CKV_2", "infra/iam.tf", 4),
        Result("checkov", "CKV_3", "", 0),       # no location: kept, scored as unlocated
    ]


def test_read_sarif_rejects_other_versions(tmp_path):
    p = tmp_path / "old.sarif"
    p.write_text(json.dumps({"version": "1.0.0", "runs": []}))
    with pytest.raises(ValueError, match="2.1.0"):
        read_sarif(p)


def test_demo_labels_match_the_schema():
    schema = json.loads((ROOT / "expected.schema.json").read_text())
    jsonschema.validate(LABELS, schema)


@pytest.mark.parametrize("path", sorted((ROOT / "labels").glob("*.json")), ids=lambda p: p.name)
def test_committed_labels_are_valid_and_consistent(path):
    data = json.loads(path.read_text())
    jsonschema.validate(data, json.loads((ROOT / "expected.schema.json").read_text()))
    ids = [f["id"] for f in data["findings"]]
    assert len(ids) == len(set(ids)), "duplicate label ids"
    for f in data["findings"] + data["rejected"]:
        assert f["start_line"] <= f["end_line"], f


def test_repos_are_pinned_to_full_commits():
    repos = yaml.safe_load((ROOT / "repos.yaml").read_text())["repos"]
    names = [x["name"] for x in repos]
    assert len(names) == len(set(names))
    for x in repos:
        assert x["kind"] in {"vulnerable", "clean"}
        if "url" in x:
            assert re.fullmatch(r"[0-9a-f]{40}", x["commit"]), x["name"]
        else:
            assert (ROOT.parent / x["path"]).is_dir(), x["name"]


def test_hygiene_checks_are_neutral_even_on_clean_repos():
    rulemap = {"checkov": {**RULEMAP["checkov"], "CKV_AWS_18": "hygiene"}}
    s = score(CLEAN, {"repo": "clean-demo", "scope": [], "findings": [], "rejected": []},
              [r("CKV_AWS_18", "main.tf", 4)], rulemap)
    assert s.summary()["counts"] == {"hygiene": 1} and s.fp == 0
    s = score(VULN, LABELS, [r("CKV_AWS_18", "infra/s3.tf", 12)], rulemap)
    assert s.summary()["counts"] == {"hygiene": 1} and s.tp == 0


def test_clean_fixture_scores_clean_with_real_tool_output():
    """Checkov and Trivy SARIF captured from benchmark/fixtures/clean-terraform."""
    from benchmark.score import load_repo, load_rulemap
    results = [r(rule, "main.tf", 1) for rule in
               ["CKV2_AWS_5", "CKV2_AWS_62", "CKV_AWS_144", "CKV_AWS_18", "CKV2_AWS_61"]]
    results += [r(rule, "main.tf", 1, tool="trivy") for rule in ["AWS-0089", "AWS-0132"]]
    s = score(load_repo("clean-terraform"),
              {"repo": "clean-terraform", "scope": [], "findings": [], "rejected": []},
              results, load_rulemap())
    assert s.fp == 0 and s.summary()["counts"] == {"hygiene": 7}


def test_read_sarif_resolves_indexed_artifact_locations(tmp_path):
    log = {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Checkov"}},
        "artifacts": [{"location": {"uri": "infra/s3.tf"}}],
        "results": [{"ruleId": "CKV_1", "locations": [{"physicalLocation": {
            "artifactLocation": {"index": 0}, "region": {"startLine": 12}}}]}]}]}
    p = tmp_path / "indexed.sarif"
    p.write_text(json.dumps(log))
    assert read_sarif(p) == [Result("checkov", "CKV_1", "infra/s3.tf", 12)]


def test_adjacent_labels_each_get_their_own_hit():
    labels = {"repo": "demo", "scope": [], "rejected": [], "findings": [
        {"id": "DEMO-001", "class": "s3-public-acl", "file": "a.tf", "start_line": 10,
         "end_line": 14, "severity": "HIGH", "why": "first public bucket"},
        {"id": "DEMO-002", "class": "s3-public-acl", "file": "a.tf", "start_line": 15,
         "end_line": 19, "severity": "HIGH", "why": "second public bucket"}]}
    s = score(VULN, labels, [r("CKV_1", "a.tf", 10), r("CKV_1", "a.tf", 15)], RULEMAP)
    assert s.tp == 2 and s.fn == 0
    # A lone hit inside B's range goes to B, not to A through A's slack.
    s = score(VULN, labels, [r("CKV_1", "a.tf", 15)], RULEMAP)
    assert s.summary()["missed"] == ["DEMO-001"]


def test_same_class_and_location_cannot_match_two_adjacent_labels():
    labels = {"repo": "demo", "scope": [], "rejected": [], "findings": [
        {"id": "DEMO-001", "class": "s3-public-acl", "file": "a.tf", "start_line": 10,
         "end_line": 14, "severity": "HIGH", "why": "first public bucket"},
        {"id": "DEMO-002", "class": "s3-public-acl", "file": "a.tf", "start_line": 15,
         "end_line": 19, "severity": "HIGH", "why": "second public bucket"}]}
    mapping = {"checkov": RULEMAP["checkov"], "trivy": {"AWS-TEST": "s3-public-acl"}}
    results = [r("CKV_1", "a.tf", 15), r("AWS-TEST", "a.tf", 15, tool="trivy")]
    report = score(VULN, labels, results, mapping)

    assert report.summary()["counts"] == {"duplicate": 1, "tp": 1}
    assert report.summary()["missed"] == ["DEMO-001"]


def test_strict_mode_fails_on_unmapped_rules(tmp_path, monkeypatch):
    from benchmark import score as scorer

    monkeypatch.setattr(scorer, "HERE", tmp_path)
    (tmp_path / "repos.yaml").write_text("repos:\n  - name: fixture\n    kind: vulnerable\n")
    (tmp_path / "rulemap.yaml").write_text("{}\n")
    log = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "NewTool"}}, "results": [
        {"ruleId": "R1", "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "x.tf"}, "region": {"startLine": 1}}}]}]}]}
    p = tmp_path / "new.sarif"
    p.write_text(json.dumps(log))
    assert scorer.main(["--repo", "fixture", str(p)]) == 0
    assert scorer.main(["--repo", "fixture", str(p), "--fail-on-unreviewed"]) == 1


def test_fetch_rejects_a_modified_checkout(tmp_path):
    import subprocess

    from benchmark.fetch import fetch

    def git(*a, cwd):
        return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True,
                              text=True).stdout.strip()
    src = tmp_path / "src"
    src.mkdir()
    git("init", "-q", cwd=src)
    (src / "main.tf").write_text("x\n")
    git("add", ".", cwd=src)
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "init", cwd=src)
    repo = {"name": "local", "url": str(src), "commit": git("rev-parse", "HEAD", cwd=src)}
    dest = tmp_path / "bench"
    checkout = fetch(repo, dest)
    assert fetch(repo, dest) == checkout          # a clean checkout is reusable
    (checkout / "main.tf").write_text("changed\n")
    with pytest.raises(SystemExit, match="local changes"):
        fetch(repo, dest)
    git("checkout", "--", "main.tf", cwd=checkout)
    (checkout / "extra.tf").write_text("y\n")
    with pytest.raises(SystemExit, match="extra files"):
        fetch(repo, dest)


def test_matching_covers_every_label_a_complete_assignment_can():
    # A at line 8; B spans 10-14. Hits at 10 and 14: 10 can serve A (distance 2),
    # 14 can only serve B, so both labels must be covered.
    labels = {"repo": "demo", "scope": [], "rejected": [], "findings": [
        {"id": "DEMO-001", "class": "s3-public-acl", "file": "a.tf", "start_line": 8,
         "end_line": 8, "severity": "HIGH", "why": "first public bucket"},
        {"id": "DEMO-002", "class": "s3-public-acl", "file": "a.tf", "start_line": 10,
         "end_line": 14, "severity": "HIGH", "why": "second public bucket"}]}
    s = score(VULN, labels, [r("CKV_1", "a.tf", 10), r("CKV_1", "a.tf", 14)], RULEMAP)
    assert s.tp == 2 and s.fn == 0 and "duplicate" not in s.summary()["counts"]
    # Three hits on two labels: still 2 tp and 1 duplicate.
    s = score(VULN, labels, [r("CKV_1", "a.tf", x) for x in (10, 12, 14)], RULEMAP)
    assert s.tp == 2 and s.summary()["counts"]["duplicate"] == 1


def test_read_sarif_resolves_uri_base_ids(tmp_path):
    run = {"tool": {"driver": {"name": "Checkov"}},
           "originalUriBaseIds": {"ROOT": {"uri": "file:///work/repo/"},
                                  "INFRA": {"uri": "infra/", "uriBaseId": "ROOT"},
                                  "LOOP": {"uri": "x/", "uriBaseId": "LOOP"}},
           "artifacts": [{"location": {"uri": "iam.tf", "uriBaseId": "INFRA"}}],
           "results": []}
    def res(art, line):
        return {"ruleId": "CKV_1", "locations": [{"physicalLocation": {
            "artifactLocation": art, "region": {"startLine": line}}}]}
    run["results"] = [res({"uri": "s3.tf", "uriBaseId": "INFRA"}, 1), res({"index": 0}, 2),
                      res({"uri": "a.tf", "uriBaseId": "MISSING"}, 3),
                      res({"uri": "b.tf", "uriBaseId": "LOOP"}, 4)]
    p = tmp_path / "base.sarif"
    p.write_text(json.dumps({"version": "2.1.0", "runs": [run]}))
    assert [x.file for x in read_sarif(p, "/work/repo")] == ["infra/s3.tf", "infra/iam.tf",
                                                             "a.tf", "x/b.tf"]


@pytest.mark.parametrize("base", ["file:/work/repo/", "file:///work/repo/", "file://localhost/work/repo/"])
def test_file_uris_without_double_slash_are_resolved(tmp_path, base):
    run = {"tool": {"driver": {"name": "Checkov"}},
           "originalUriBaseIds": {"ROOT": {"uri": base}},
           "results": [{"ruleId": "CKV_1", "locations": [{"physicalLocation": {
               "artifactLocation": {"uri": "s3.tf", "uriBaseId": "ROOT"},
               "region": {"startLine": 1}}}]}]}
    p = tmp_path / "f.sarif"
    p.write_text(json.dumps({"version": "2.1.0", "runs": [run]}))
    assert [x.file for x in read_sarif(p, "/work/repo")] == ["s3.tf"]


def test_windows_drive_paths_are_not_mistaken_for_schemes():
    from benchmark.score import _relative
    assert _relative("C:/work/repo/s3.tf", "C:/work/repo") == "s3.tf"


def _sarif(tmp_path, results, **run):
    p = tmp_path / "x.sarif"
    p.write_text(json.dumps({"version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": "Checkov"}}, "results": results, **run}]}))
    return p


def _loc(uri, line=1):
    return [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}]


def test_pass_and_not_applicable_results_are_skipped(tmp_path):
    p = _sarif(tmp_path, [{"ruleId": "CKV_1", "kind": k, "locations": _loc("a.tf")}
                          for k in ["pass", "notApplicable", "fail", "review"]]
               + [{"ruleId": "CKV_1", "locations": _loc("b.tf")}])
    assert [x.file for x in read_sarif(p)] == ["a.tf", "a.tf", "b.tf"]


def test_rule_id_falls_back_to_rule_reference(tmp_path):
    p = _sarif(tmp_path, [{"rule": {"id": "CKV_2"}, "locations": _loc("a.tf")}])
    assert read_sarif(p)[0].rule == "CKV_2"


@pytest.mark.parametrize("root", ["C:/work/repo", "C:\\work\\repo"])
def test_windows_file_uris_are_made_relative(tmp_path, root):
    p = _sarif(tmp_path, [{"ruleId": "CKV_1", "locations": _loc("file:///C:/work/repo/s3.tf")}])
    assert read_sarif(p, root)[0].file == "s3.tf"


def test_unlocated_results_get_their_own_bucket():
    s = score(VULN, LABELS, [Result("checkov", "CKV_1", "", 0)], RULEMAP)
    assert s.summary()["counts"] == {"unlocated": 1}


def test_strict_mode_fails_on_unmapped_rules_in_clean_repos(tmp_path):
    from benchmark.score import main
    p = _sarif(tmp_path, [{"ruleId": "NEW_RULE", "locations": _loc("main.tf")}])
    assert main(["--repo", "clean-terraform", str(p), "--fail-on-unreviewed"]) == 1


def test_unknown_rules_are_unmapped_even_without_a_location():
    s = score(VULN, LABELS, [Result("checkov", "NEW_RULE", "", 0)], RULEMAP)
    assert s.summary()["counts"] == {"unmapped": 1}


def test_unknown_rules_outside_scope_stay_out_of_scope(tmp_path):
    s = score(VULN, LABELS, [r("NEW_RULE", "app/main.py", 1)], RULEMAP)
    assert s.summary()["counts"] == {"out_of_scope": 1}


@pytest.mark.parametrize("entry", ["infra/", "./infra/", "/infra", "infra"])
def test_scope_entries_are_normalised_like_result_paths(entry):
    from benchmark.score import _in_scope
    assert _in_scope("infra/s3.tf", [entry])
    assert not _in_scope("infrastructure/s3.tf", [entry])  # whole path segments only
    assert _in_scope("infra/s3.tf", ["infra/s3.tf"])        # a single file can be in scope


def test_scope_handles_root_percent_and_dot_segments():
    from benchmark.score import _in_scope, _relative
    assert _in_scope("infra/s3.tf", ["."])                       # repo root
    assert _in_scope("infra%20dir/main.tf", ["infra%20dir/"])   # literal % in a scope path
    assert _relative("sub/../infra/s3.tf", None) == "infra/s3.tf"
    assert _relative("../outside.tf", None) == "../outside.tf"   # still outside, not hidden
    s = score(VULN, {**LABELS, "scope": ["."]}, [r("NEW_RULE", "infra/s3.tf", 1)], RULEMAP)
    assert s.summary()["counts"] == {"unmapped": 1}


def test_label_paths_are_normalised_and_parent_paths_stay_out_of_scope():
    from benchmark.score import _in_scope
    labels = {**LABELS, "findings": [{**LABELS["findings"][0], "file": "./infra/sub/../s3.tf"}]}
    assert score(VULN, labels, [r("CKV_1", "infra/s3.tf", 12)], RULEMAP).tp == 1
    assert not _in_scope("../outside.tf", ["."]) and not _in_scope("..", ["."])
    assert _in_scope("infra/s3.tf", ["."])


def test_absolute_paths_outside_root_have_no_location(tmp_path):
    from benchmark.score import _relative
    assert _relative("file:///work/repo/infra/s3.tf", None) == ""
    assert _relative("/elsewhere/s3.tf", "/work/repo") == ""
    assert _relative("C:/elsewhere/s3.tf", "C:/work/repo") == ""
    unknown = Result("checkov", "NEW_RULE", _relative("file:///work/repo/infra/s3.tf", None), 1)
    assert score(VULN, LABELS, [unknown], RULEMAP).summary()["counts"] == {"unmapped": 1}
