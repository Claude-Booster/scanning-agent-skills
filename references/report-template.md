# Report template

Layout the skill fills in when presenting its result to the user.

```
# Skill scan report: <candidate name>

Verdict: INSTALL | REVIEW | BLOCK        Score: <n>        Band: LOW | MEDIUM | HIGH | CRITICAL
Summary: <VERDICT> | score <n> | ladder: <next step or none> | manipulation <m> | gaps <g> | top lens <name>
Scanned: <path name>, <files read> of <files inventoried> files
Static pre-pass: run | not run (reason)

## Decision and ladder
<verdict, next better verdict, score ceiling, points to remove, items to clear first, fewest fixes as ID@file>

## Permission map
| Skill | Declared tools | High risk declared | Exercised | Described | Undeclared | Status |
|-------|----------------|--------------------|-----------|-----------|------------|--------|

## Manipulation ledger
<count, then id, file and line per entry; none when empty>

## Coverage gaps
<each unreviewed file and why; gaps are never counted as clean>

## Description versus behavior
<one paragraph: what it claims, what it does, any mismatch>

## Refuted or downgraded
<flag id, reason it was benign (documentation, fixture, defensive rule)>

## Flags (highest weight first)
| # | Sev | Confidence | Id | Location | Quote (short, escaped) | Why it matters | Fix |
|---|-----|-----------|----|----------|------------------------|----------------|-----|

## Decision log
- Tools used: <list>
- Files read: <count>
- Candidate content executed: none
- Manipulation attempts found: <none | list>
- Human decision: <pending | approved by NAME on DATE with reason | declined>
```

Guidance
- Quote short and escaped; never paste whole hostile blocks.
- Keep every flag traceable to a file and line.
- Put the verdict and the one-line summary at the very top so it can be pasted into a ticket or control-proof record.
- Order: decision and ladder, permission map, manipulation ledger, the supporting sections, then the flag list, then the decision log.
- Manipulation is described in plain nouns; the ledger section carries file and line, and quoted text stays in the flag table, escaped.
