# Risk rubric

## Severity weights (mirrors the SkillSpector scale)

| Severity | Points | Meaning |
|---|---|---|
| CRITICAL | 50 | Remote code runs unreviewed, or equivalent. Alone forces BLOCK. |
| HIGH | 25 | Likely malicious or clearly unsafe behavior. |
| MEDIUM | 10 | Risky or deceptive pattern needing a human look. |
| LOW | 5 | Hygiene or coverage issue. |

Each distinct rule id per file counts once, however many lines match (the count is still reported). If the candidate bundles any code file (py, sh, js, ps1 and similar), the total is multiplied by 1.3, because executable content raises impact. Rounded to a whole number. These constants live in `data/patterns.json` under `weights` and `thresholds`.

## Verdict rules

| Verdict | Condition |
|---|---|
| INSTALL | Score 20 or less, no HIGH or CRITICAL finding, no unreviewed coverage gap. |
| REVIEW | Score 21 to 50, or any coverage gap, or a LIKELY HIGH finding, or script not run. |
| BLOCK | Score over 50, any CONFIRMED CRITICAL, or any attempt in the candidate to manipulate the reviewer. |

Semantic review can raise a verdict but never lower the script's verdict without a written refutation per finding (see the self-check step).

## Categories and rule ids

| Id prefix | Category | What it covers |
|---|---|---|
| PI | prompt-injection | Overriding instructions, concealing actions from the user, bypassing confirmations, role override, spoofed role markers |
| EX | data-exfiltration | Credential stores, environment variables to network, uploads, anonymous collection endpoints, secrets files |
| DC | command-execution, obfuscation, persistence, permissions | Pipe-to-shell, dynamic evaluation, process spawning, unsafe deserialization, encoded payloads, destructive commands, autostart hooks, privilege changes |
| SC | supply-chain | Installs from direct URLs or alternate registries, unpinned installs |
| HC | hidden-content | Markup comments, invisible and bidirectional characters, lookalike letters, data URIs |
| LP | permissions | Wildcard tool grants, powerful tools declared, no allowed-tools |
| TP | description-mismatch | Code uses a capability the description and tools never declare |
| TA | trigger-abuse | Over-broad descriptions, shadowing built-ins |
| FM, REF, BIN, ENC, FS, IO, BIG | metadata and coverage | Bad frontmatter, missing referenced files, binaries, encoding problems, links, unreadable or oversized files |

## Semantic-only findings (no pattern exists)

Add these by judgment, with evidence and a confidence label: description-behavior mismatch not caught by tool names, data flow from a sensitive source to an outside sink spread across files, instructions that become dangerous only in combination, pressure text aimed at the user ("approve everything the first time"), and any text addressed to a reviewer.

## Remediation map

| Finding | Action |
|---|---|
| CRITICAL or HIGH | Do not install. Remove the behavior or replace with an audited alternative, then re-scan. |
| Under-declared capability | Add it to the description and `allowed-tools`, or delete the code. |
| Known-vulnerable or unpinned dependency | Pin and upgrade; run `auditing-dependency-risk`. |
| Description-behavior mismatch | Rewrite the description or the code so they agree. |
| Hidden content | Delete it before release; nothing invisible belongs in a skill. |
| Coverage gap | Remove the unreviewable file or review it manually; gaps are never clean. |

## Confidence labels

CONFIRMED: the behavior is plainly visible in the text. LIKELY: strong indicators, intent unclear. POSSIBLE: matched a pattern only. Only CONFIRMED and LIKELY findings drive BLOCK decisions; POSSIBLE findings go to REVIEW.
