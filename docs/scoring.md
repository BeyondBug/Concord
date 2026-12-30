# Triage and arbitration scoring

This is the target design from IJEDR2604250 (October 2026), Algorithms 1 and 2.
The Go server implements it in `internal/triage` (pure functions) and
`internal/findings/triage.go` (applied to stored findings), from
[#68](https://github.com/BeyondBug/Concord/issues/68). The Python runtime still
uses its earlier scoring logic. The paper's reported results come from a seeded
simulation (`20261015`), not from this code.

## In the Go server today

- `θ` is set with `CONCORD_TRIAGE_THETA` (default `HIGH`). `w`, `β` and `δ`
  use the defaults below.
- The duplicate set `H` is earlier triaged findings in the same repository,
  file and line whose rules map to the same class in
  `benchmark/rulemap.yaml`, plus places already triaged in the same scan. So
  Checkov and Trivy flagging one bucket count once.
- The only deterministic rule so far is the known CVE rule: a `CVE-` rule ID
  whose message gives the installed and fixed versions.
- Verdicts come from the scanners: each agent's evidence is the results it
  owns on the artifact (Checkov and Trivy belong to infra, Semgrep and others
  to security). Scanners only say `risky`, so until the LLM agents land
  (Stage 3) every escalation ends as `OWNER` or `AGREED`.
- No rule has a benchmark precision yet (step 24), so a real disagreement
  would go to human review.
- The witness `e_k` comes from HolmesGPT when `HOLMESGPT_URL` is set (worker
  and DefectDojo sync only, not SARIF ingest). It is asked once per artifact,
  and only when eligible verdicts disagree, because when all agree the result
  is `AGREED` whatever `e` is. HolmesGPT gets each risky agent's claim and
  evidence and names the agents whose claim the running system confirms.
  `e_k = 1` only for a named agent and only if at least one of HolmesGPT's tool
  calls returned data. A model claim with no observation behind it counts as
  `0`. The answer, or the error, is stored on the finding under `witness`. A
  failing HolmesGPT leaves every `e_k = 0` and never fails triage.

## Triage gate (Algorithm 1, Equation 1)

`g(f) = FAST if h(f) ∈ H or (m(f) = 1 and s(f) < θ), otherwise ESCALATE`.

Check the fingerprint `h(f)` against the set `H` of previously seen
fingerprints first. A hit is `DUPLICATE` at any severity. For other findings,
`m(f) = 1` means a deterministic rule matched, such as a known CVE and a
confirmed affected version. Take the fast path with reason `RULE` and the
rule's remediation note only when the ordinal severity `s(f)` is strictly
below the configurable threshold `θ` (default `HIGH`). Escalate everything
else, including novel or ambiguous findings, and record `ESCALATE`.

## Structured verdict

Route the escalated finding to its domain agent. Each agent returns a verdict
for the artifact with these required fields.

| Field | Allowed values |
| --- | --- |
| `verdict` | `risky` or `acceptable` |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `INFORMATIONAL` |
| `evidence` | List of `{file, line, rule}` with a repository-relative path, a positive 1-based line number and a scanner rule ID |

Only valid structured verdicts with at least one evidence entry enter
arbitration. Record the owning agent's verdict when it is the only eligible
verdict. With zero eligible verdicts, record that no decision was made and
request review. When eligible agents agree about an artifact, record `AGREED`.

## Disagreement on one artifact (Algorithm 2, Equations 3 and 4)

Score each eligible verdict `k` about artifact `a` using
`S_k(a) = r_k × w(s_k) × (1 + β × e_k)`.

- `r_k` is the mean benchmark precision of the distinct scanner rules cited
  in the verdict. For each scanner and rule, compute `TP / (TP + FP)` from
  adjudicated reports on the [pinned benchmark](../benchmark/README.md), using
  matched true positives and reviewed false positives. Exclude duplicates,
  hygiene, and results outside the reviewed ground truth. A missing or zero
  denominator leaves that rule uncalibrated. Send disagreements involving
  uncalibrated evidence to review.
- `w(s_k)` defaults to `1.10` for a `risky` verdict at `HIGH` or `CRITICAL`
  and `1.00` otherwise. `e_k` is `1` for independent confirmation of that
  verdict by Observability and `0` otherwise. `β` defaults to `0.25`.

Order the scores from highest to lowest. For the top two, the relative margin
is `Δ(a) = (S_1 − S_2) / S_1`. If `S_1 > 0` and `Δ(a) ≥ δ`, accept the
top verdict. Otherwise send the disagreement to the PR for human review.
`δ` defaults to `0.10`. Record the verdicts, score inputs, margin and decision
in the audit trail. Table 5 of the paper uses these defaults in its simulation.
