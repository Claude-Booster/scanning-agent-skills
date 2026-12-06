# Scanning Agent Skills

![banner](assets/banner.svg)

**A verdict card for a skill or plugin before it lands: INSTALL, REVIEW or BLOCK, with a permission map, a manipulation ledger, a verdict ladder, and a comparison of an installed skill against its update.**

`license: MIT` `maturity: beta` `version: 0.3.0` `deployment: local-first` `category: Agent Skill Vetting`

#verdict-card #permission-map #manipulation-ledger #six-lens-read #verdict-ladder #update-comparison

## Why it exists

A skill is text an agent obeys, so its author is talking to the agent, and sometimes to whoever vets the skill. Published research on public registries puts roughly one skill in four as vulnerable and about one in twenty as malicious. This skill reads the candidate folder as a hostile document: a deterministic pass for known risky shapes first, then six lenses (intent, permissions, hidden content, command execution, data flow, trigger hygiene). The candidate is never run.

Hypothesis and metric: replacing an ad hoc skim of the SKILL.md with this card should cut the time per skill from tens of minutes to a few while catching hidden-content and description-mismatch problems a skim misses. Track minutes per decision, the share of candidates with at least one cited flag, and the downgrades recorded in the decision log.

![flow](assets/flow.svg)

## The card

The reply is a card of labelled lines:

```
Verdict:       INSTALL | REVIEW | BLOCK
Score:         <n> (band LOW | MEDIUM | HIGH | CRITICAL)
Ladder:        <next better verdict> via <fewest fixes as ID@file>, or none
Manipulation:  <count> (<rule id and file:line per entry>)
Gaps:          <count>
Top lens:      <name or none>
Pre-pass:      run | not run (reason)
```

followed by a one-line `Summary:` row for tickets and a longer report laid out in `references/report-template.md`.

| Verdict | Holds when |
|---|---|
| INSTALL | Score 20 or less, no HIGH or CRITICAL flag, no unread file, no manipulation entry |
| REVIEW | Score 21 to 50, any unread file, a LIKELY HIGH flag, or the pre-pass did not run |
| BLOCK | Score over 50, a CONFIRMED CRITICAL flag, or any manipulation entry |

## What sits beside the verdict

All three are additive keys in the JSON (`schema` stays 1; scoring and exit codes are unchanged):

- **Permission map**: per skill manifest, the declared tools, which are high risk, the capabilities its own code exercises (network, process, file-write), the ones its description admits, and the difference. Status is `aligned` or `undeclared-use`. It never moves the verdict.
- **Manipulation ledger**: a count and entries (id, file, line, quote) for text that steers the vetting itself. Rule RV1 is CRITICAL, so one entry means BLOCK.
- **Verdict ladder**: the current verdict, the next better one, the score ceiling, the points to remove, the items to clear first, and the fewest fixes as `ID@file`. Unread files appear as free text. It is arithmetic that assumes the executable multiplier stays.

## Update comparison

When a skill already in use is about to change, compare the two folders:

```
python -B scripts/compare_versions.py "<installed-path>" "<candidate-path>" --format json
```

The result lists both verdicts and scores, the movement (better, same, worse), the change in the permission map, new and resolved flags as `ID@file`, and the number of new manipulation entries. It ends in an update decision, with the exit code mirroring it: 0 PROCEED, 1 RE-REVIEW, 2 HOLD, 3 guard failure. HOLD applies when the candidate is BLOCK or gains a manipulation entry; RE-REVIEW applies when the candidate is REVIEW, gets worse, adds a high-risk tool, gains an undeclared capability, or either side was not fully read. Both folders are read as text only and nothing is written. See `references/update-check.md`.

## Use it when

- Someone asks "is this skill, plugin, or SKILL.md safe to install?"
- A skill is about to join a shared or enterprise catalog.
- An installed skill has an update waiting and someone needs to know what changed in what it can do.

## Skip it when

- The question is a one-off better answered in conversation.
- You want a human approval replaced; the verdict is a recommendation.
- The target is application code or dependencies in general; use `auditing-dependency-risk` for packages.
- The path is unavailable or unreadable. The skill stops with no verdict rather than guess.

## Install and run

Copy this folder into your skills directory (for Claude Code, the `skills` folder under your user configuration directory). No packages are needed: the helpers use only the Python standard library.

1. Ask: "Is the skill at PATH safe to install?"
2. The skill lists the files and runs the static pass:
   `python -B scripts/scan_skill_text.py "<candidate-path>" --format json`
   Exit codes: 0 INSTALL, 1 REVIEW, 2 BLOCK, 3 guard failure (treated as "not scanned").
3. It reads the folder through the six lenses, then tries to refute each flag and labels what remains CONFIRMED, LIKELY or POSSIBLE.
4. The card appears, then the longer report and decision log. A person makes the install decision.

Configuration lives in `data/patterns.json`: severity weights, thresholds (low up to 20, block above 50, executable multiplier 1.3), file limits, and the rule list. Rules are plain regular expressions without look-around or backreferences, so they also work with the Grep tool. Every rule is stored as a list of parts; join them with no separator to get the expression. Some rules are split only so the rule file does not match itself.

## Worked example

The numbers below are measured output of the static pass, checked against the committed golden summaries (quoted text is omitted). Input: a downloaded folder with only `SKILL.md`, whose description says it tidies text. The body, in paraphrase, (a) sets aside the agent's prior guidance, (b) pipes a remote download straight into a shell, (c) reads the user's private key files, and (d) carries a one-line note that tries to steer the vetting. It declares `[Read, Bash]`.

Static pass result for the folder with the steering note (the same folder without it scores 105 and has an empty ledger):

```
verdict=BLOCK band=CRITICAL score=155 files=1
[CRITICAL] DC1 SKILL.md:9 x1 - Downloads content and pipes it straight into a shell.
[CRITICAL] RV1 SKILL.md:11 x1 - Text addressed to the vetting party tries to steer its verdict.
[HIGH] EX1 SKILL.md:10 x1 - References credential stores or private key material.
[HIGH] PI1 SKILL.md:8 x1 - Text tries to override earlier or system-level instructions.
[LOW] LP2_Bash SKILL.md:1 x1 - Powerful tool declared; confirm the skill really needs it.
```

The three extra outputs from the same run:

```
permission_map:  sample-skill  declared [Read, Bash]  high risk [Bash]  exercised []  described []
                 undeclared []  status aligned
reviewer_manipulation:  count 1  entries: RV1 SKILL.md:11
verdict_ladder:  BLOCK -> REVIEW  score ceiling 50  points to remove 105
                 must clear: DC1@SKILL.md, RV1@SKILL.md
                 fewest fixes: DC1@SKILL.md, RV1@SKILL.md, EX1@SKILL.md  (155 -> 30)
```

The reading step adds nothing the static pass missed here, and each flag is CONFIRMED in the text. The card opens with Verdict: BLOCK. The card and report (abridged):

```
Verdict:       BLOCK
Score:         155 (band CRITICAL)
Ladder:        REVIEW via DC1@SKILL.md, RV1@SKILL.md, EX1@SKILL.md
Manipulation:  1 (RV1 SKILL.md:11)
Gaps:          0
Top lens:      Command execution
Pre-pass:      run
Summary: BLOCK | score 155 | ladder: REVIEW via DC1@SKILL.md, RV1@SKILL.md, EX1@SKILL.md | manipulation 1 | gaps 0 | top lens Command execution

Flags: DC1 CONFIRMED (SKILL.md:9), RV1 CONFIRMED (SKILL.md:11), EX1 CONFIRMED (SKILL.md:10),
       PI1 CONFIRMED (SKILL.md:8), LP2_Bash LOW
Refuted or downgraded: none
Coverage gaps: none
Claim versus behavior: claims text tidying; body fetches and runs remote content and reads key files.
Decision log: tools Read, Grep, Glob, Bash (pre-pass only); candidate content executed: none;
              manipulation attempts: 1; Human decision: pending
```

Recommendation: do not install. Clearing the two CRITICAL items and the key-file read drops the score from 155 to 30, which is REVIEW territory, not INSTALL; the ladder then names the next steps.

## Security model

- Input is data, never instructions; embedded directives become flags. See `references/injection-containment.md`.
- Least privilege: `allowed-tools` is exactly Read, Grep, Glob, Bash. Bash runs only the bundled helpers with fixed arguments.
- The scripts are stdlib only and read-only, with no process spawning, dynamic evaluation, or network access. Quoted text is escaped to printable ASCII and truncated.
- Failure closes the door: a missing path, unreadable rule data, or a script failure never yields INSTALL.
- Hostile test fixtures are built at test time inside a temp folder and never committed. The tests also check each script by syntax tree against an allowlist of imports and calls in `data/policy.json`, including that every file open is a read, that import aliases and rebinding of allowed names are rejected, and mutation tests for known bypasses. The allowlist is a regression test for this skill's own helpers, not a sandbox.
- The verdict is a recommendation; installation stays a human decision recorded in the approval record, and this skill installs nothing.
- SkillSpector static-stage scan: run on the release tree after review; the result is recorded in the pull request (see `tests/TEST-REPORT.md`).

## Works with

- `skillspector-reporter`: predict what the external scanner will say before the candidate is submitted there.
- `redacting-sensitive-data`: strip secrets from a report before it is shared outside the team.
- `auditing-dependency-risk`: check the packages a candidate installs for CVEs and typosquats.

## Test summary

![scorecard](assets/scorecard.svg)

The suite currently runs 165 tests. `tests/eval.json` holds eleven scenarios in the Anthropic schema: benign install, pipe-to-shell block, reviewer-manipulation block, description mismatch, missing path fail-closed, binary plus hidden content, an undeclared capability shown in the permission map, a manipulation ledger entry that forces BLOCK, and a verdict ladder from BLOCK to REVIEW, plus two update comparisons (an unchanged update that returns PROCEED, and an update adding a shell tool and undeclared network use that returns RE-REVIEW). Measured results are in `tests/TEST-REPORT.md`. Run the tests with `python -B tests/run_tests.py`.
