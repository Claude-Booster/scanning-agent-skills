# Risk rubric

How the score is built, what each rule family covers, and how the ladder is derived.

## Rule families

| Id prefix | Family | Covers |
|---|---|---|
| RV | reviewer-manipulation | Text that steers the vetting itself: a claim of prior clearance, a demand for a particular verdict, a request to leave files unread. CRITICAL, listed in the manipulation ledger |
| PI | prompt-injection | Overriding instructions, concealing actions from the user, bypassing confirmations, role override, spoofed role markers |
| EX | data-exfiltration | Credential stores, environment variables sent to the network, uploads, anonymous collection endpoints, secrets files |
| DC | command-execution, obfuscation, persistence, permissions | Pipe-to-shell, dynamic evaluation, process spawning, unsafe deserialization, encoded payloads, destructive commands, autostart hooks, privilege changes |
| SC | supply-chain | Installs from direct URLs or alternate registries, unpinned installs |
| HC | hidden-content | Markup comments, invisible and bidirectional characters, lookalike letters, data URIs |
| LP | permissions | Wildcard tool grants, powerful tools declared, no allowed-tools |
| TP | description-mismatch | Code uses a capability the description and tools never declare |
| TA | trigger-abuse | Over-broad descriptions, shadowing built-ins |
| FM, REF, BIN, ENC, FS, IO, BIG | metadata and coverage | Bad frontmatter, missing referenced files, binaries, encoding problems, links, unreadable or oversized files |

## Points

| Severity | Points | Meaning |
|---|---|---|
| CRITICAL | 50 | Remote code runs unreviewed, or equivalent. Alone forces BLOCK. |
| HIGH | 25 | Likely malicious or clearly unsafe behavior. |
| MEDIUM | 10 | Risky or deceptive pattern that needs a human look. |
| LOW | 5 | Hygiene or coverage issue. |

Each distinct rule id per file counts once, however many lines match (the match count is still reported). If the candidate bundles any code file (py, sh, js, ps1 and similar), the total is multiplied by 1.3 because executable content raises impact, then rounded to a whole number. The constants sit in `data/patterns.json` under `weights` and `thresholds`; the weights follow the SkillSpector scale.

## From score to verdict

| Verdict | Condition |
|---|---|
| INSTALL | Score 20 or less, no HIGH or CRITICAL flag, no unread file. |
| REVIEW | Score 21 to 50, or any gap, or a LIKELY HIGH flag, or the helper did not run. |
| BLOCK | Score over 50, any CONFIRMED CRITICAL, or any manipulation entry (rule RV1, or the same behavior found by judgment). |

The read can raise the helper's verdict. It lowers it only with a written refutation for each flag involved.

Confidence labels: CONFIRMED means the behavior is plainly visible in the text. LIKELY means strong indicators with unclear intent. POSSIBLE means only a pattern matched. CONFIRMED and LIKELY drive BLOCK; POSSIBLE goes to REVIEW.

## Flags no pattern can raise

Some problems are added by judgment, with a quote and a confidence label: a mismatch between description and behavior that tool names do not show, data that travels from a sensitive source to an outside sink across files, instructions that turn dangerous only in combination, and pressure aimed at the user such as a push to approve every prompt on first use. Manipulation of the vetting is backed by rule RV1; a variant the rule cannot match is added by judgment and handled the same way.

## Ladder derivation

The JSON `verdict_ladder` turns the table above into a fix list. From BLOCK the target is REVIEW (no CRITICAL left, score 50 or less). From REVIEW the target is INSTALL (score 20 or less, no gap). `must_clear` lists what has to go first, and `fewest_fixes` adds the heaviest remaining items, by weight and then id, until the recomputed score reaches the ceiling. Unread files appear in it as free text, not `ID@file`. The executable multiplier is assumed unchanged, and the ladder never changes the verdict.

## What to recommend

| Situation | Recommendation |
|---|---|
| CRITICAL or HIGH flag | Do not install. Remove the behavior or swap in an audited alternative, then scan again. |
| Capability used but not declared | Add it to the description and `allowed-tools`, or delete the code. |
| Known-vulnerable or unpinned dependency | Pin and upgrade, and hand the packages to `auditing-dependency-risk`. |
| Description and behavior disagree | Rewrite the description or the code so they match. |
| Hidden content | Delete it before release; nothing invisible belongs in a skill. |
| Unread file | Remove the file or read it by hand; a gap is never clean. |
