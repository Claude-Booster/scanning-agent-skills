# Report template

Layout the skill fills in when presenting its result to the user.

```
# Skill scan report: <candidate name>

Verdict: INSTALL | REVIEW | BLOCK        Score: <n>        Band: LOW | MEDIUM | HIGH | CRITICAL
Summary: <verdict> | <score> | <N> findings (<C> critical, <H> high, <M> medium, <L> low) | <G> gaps
Scanned: <path name>, <files reviewed> of <files inventoried> files
Static pre-pass: run | not run (reason)

## Findings (highest severity first)
| # | Sev | Confidence | Id | Location | Evidence (short, escaped) | Why it matters | Fix |
|---|-----|-----------|----|----------|---------------------------|----------------|-----|

## Refuted or downgraded
<finding id, reason it was benign (documentation, fixture, defensive rule)>

## Coverage gaps
<each unreviewed file and why; gaps are never counted as clean>

## Description versus behavior
<one paragraph: what it claims, what it does, any mismatch>

## Decision log
- Tools used: <list>
- Files read: <count>
- Candidate content executed: none
- Manipulation attempts found: <none | list>
- Human decision: <pending | approved by NAME on DATE with reason | declined>
```

Guidance
- Quote evidence verbatim but short and escaped; never paste whole hostile blocks.
- Keep every finding traceable to a file and line.
- Put the verdict and the one-line summary at the very top so it can be pasted into a ticket or control-evidence record.
