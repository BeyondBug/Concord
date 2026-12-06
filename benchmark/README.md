# Benchmark

A labeled corpus for measuring security scanners, and Concord's arbitration,
by precision and recall instead of by claims.

## Layout

| Path | What |
|---|---|
| `repos.yaml` | The corpus: each repository pinned to an exact commit, with its license and kind (`vulnerable` or `clean`). |
| `labels/<repo>.json` | Ground truth for one repository, validated by `expected.schema.json`. Labels are added one repository per PR. A metric shows `n/a` when its denominator is zero, for example recall for a repository without labels. |
| `rulemap.yaml` | Maps each tool's rule IDs to a shared issue class, so different tools are scored against the same labels. |
| `fixtures/` | Clean code written for the benchmark. Any alert on it is a false positive, except hygiene checks (see Scoring). |
| `fetch.py` | Clones every external repository at its pinned commit into `.bench/`. In-repo fixtures are used where they are, under `benchmark/fixtures/`. |
| `score.py` | Scores any tool's SARIF output against the labels. |

## How a label is made

A label is a real problem at a place in the code: file, line range, issue
class, severity and a short reason written by the reviewer. Labels do not come
from any single scanner. Candidates are collected from several tools and from
each project's own list of intentional vulnerabilities, then a human checks
every one against the code:

- real problem: added to `findings`;
- not a real problem: added to `rejected` with the reason, so a tool that
  reports it is charged a false positive.

`scope` lists the paths that were reviewed completely. Results outside it are
ignored rather than guessed at.

## Scoring

```bash
python -m benchmark.fetch
checkov -d .bench/terragoat -o sarif --output-file-path /tmp/checkov
python -m benchmark.score --repo terragoat /tmp/checkov/results_sarif.sarif --root "$PWD/.bench/terragoat"
```

A result is a true positive when its file matches a label, its line is inside
the label's range (two lines of slack either side), and its rule maps to the
label's class. Every result lands in exactly one bucket: `tp`, `duplicate`,
`fp`, `unreviewed` (in scope but not judged yet), `unmapped` (rule missing
from `rulemap.yaml`, on any repository, clean ones included), `unlocated` (no
file location, so it cannot be compared), `hygiene` (a best-practice check such
as access logging, mapped to the class `hygiene`; neither rewarded nor
punished) or `out_of_scope`. SARIF results of kind `pass` or `notApplicable`
are not problem reports and are skipped.

Precision is `tp / (tp + fp)` and recall is `tp / (tp + missed labels)`.
Unreviewed and unmapped results are reported, never silently counted as right
or wrong; `--fail-on-unreviewed` turns either one into a CI failure. `fetch`
refuses a checkout with local changes or extra files, since scanners would
otherwise read different content.
