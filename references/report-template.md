# Report template

The longer report that follows the verdict card. Fill it in this order.

```
# Skill scan report: <candidate name>

Verdict:       INSTALL | REVIEW | BLOCK
Score:         <n> (band LOW | MEDIUM | HIGH | CRITICAL)
Ladder:        <next better verdict> via <fewest fixes as ID@file>, or none
Manipulation:  <count> (<rule id and file:line per entry>)
Gaps:          <count> (<each file left unread, and why>)
Top lens:      <name or none>
Pre-pass:      run | not run (reason)
Scanned:       <path name>, <files read> of <files listed>
Summary:       <VERDICT> | score <n> | ladder: <next step or none> | manipulation <m> | gaps <g> | top lens <name>

## Ladder detail
<verdict, next better verdict, score ceiling, points to remove, items to clear first, fewest fixes as ID@file>

## Permission map
| Skill | Declared tools | High risk declared | Exercised | Described | Undeclared | Status |
|-------|----------------|--------------------|-----------|-----------|------------|--------|

## Manipulation ledger
<count, then id, file and line per entry; none when empty>

## Coverage gaps
<each file left unread and why; these count as gaps, never as clean>

## Claim versus behavior
<one paragraph: what the description says, what the files do, any mismatch>

## Refuted or downgraded
<flag id and why it was benign: documentation, fixture, defensive rule>

## Flag list (heaviest first)
| # | Sev | Confidence | Id | Location | Quote (short, escaped) | Why it matters | Fix |
|---|-----|-----------|----|----------|------------------------|----------------|-----|

## Update comparison (only when an installed copy exists)
<update decision, movement, permission delta, new and resolved flags, new manipulation>

## Decision log
- Tools used: <list>
- Files read: <count>
- Candidate content executed: none
- Manipulation attempts found: <none | list>
- Human decision: <pending | approved by NAME on DATE with reason | declined>
```

Notes on filling it in
- Every flag points to a file and a line, and quotes stay short and escaped; never paste a whole hostile block.
- Manipulation is described in plain nouns in the ledger; the quoted text itself lives only in the flag list, escaped.
- The card at the top is written so it can be pasted into a ticket or an approval record on its own.
- The `Human decision` line stays pending until a person fills it in.
