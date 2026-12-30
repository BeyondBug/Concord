# Triage and arbitration scoring

This is the target design from IJEDR2604250 (October 2026), Algorithms 1 and 2.
Implementation is tracked in [#68](https://github.com/BeyondBug/Concord/issues/68).
The current Python runtime still uses its earlier scoring logic. The paper's
reported results come from a seeded simulation (`20261015`).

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
