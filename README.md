# Scanning Agent Skills

![banner](assets/banner.svg)

**Vet a skill or plugin before it ever runs: static checks plus source-aware semantic review, ending in an INSTALL, REVIEW, or BLOCK verdict with cited evidence.**

`license: MIT` `maturity: beta` `version: 0.1.0` `deployment: local-first` `static scan: SAFE (0 findings)`

#ai #claude-code #agent-skills #secure-by-default #enterprise #automation #reasoning #productivity

## What it does

Public skill registries contain a meaningful share of vulnerable and malicious skills (published research puts roughly one in four as vulnerable and about one in twenty as malicious). This skill is a pre-install gate. It reads a candidate folder as untrusted text, runs a deterministic pre-pass for known risky shapes, then reasons over intent, permissions, hidden content, command execution, data flow, and trigger hygiene. It never runs the candidate.

Hypothesis and metric: replacing an ad hoc "skim the SKILL.md" with this gate should cut review time per skill from tens of minutes to a few minutes while catching hidden-content and description-mismatch issues a skim misses. Track: minutes per review, share of candidates with at least one cited finding, and false-positive downgrades recorded in the decision log.

![flow](assets/flow.svg)

## When to use

- Someone asks "is this skill, plugin, or SKILL.md safe to install?"
- A skill is about to be added to a shared or enterprise catalog.
- You are re-checking an installed skill after an update.

## When NOT to use

- One-off questions better answered in plain conversation.
- As a substitute for a human approval; the verdict is advisory.
- For scanning application code or dependencies in general; use `auditing-dependency-risk` for packages.
- When the path is unavailable or unreadable (the skill fails closed rather than guessing).

## Install

Copy this folder to your skills directory (for Claude Code, the `skills` folder under your user configuration directory). No packages are needed: the helper script uses only the Python standard library.

## Usage

1. Ask: "Is the skill at PATH safe to install?"
2. The skill runs the guard, inventories files, and runs the pre-pass:
   `python -B scripts/scan_skill_text.py "<candidate-path>" --format json`
   Exit codes: 0 INSTALL, 1 REVIEW, 2 BLOCK, 3 guard failure (treated as "not scanned").
3. It performs the six-lens semantic review, then a self-check that tries to refute each finding and labels confidence (CONFIRMED, LIKELY, POSSIBLE).
4. You receive the report and decision log, and make the install decision.

Configuration lives in `data/patterns.json`: severity weights, thresholds (low up to 20, block above 50, executable multiplier 1.3), file limits, and the rule list. Rules are plain regular expressions without look-around or backreferences, so they also work with the Grep tool. A few are stored in several parts, joined with no separator, only so the rule file does not match itself.

## Worked example

This is a composite built on the hostile golden fixture (`tests/golden/hostile-summary.json`): the script findings and score 105 are measured output, and the reviewer-note finding (+25) is added by hand to show the semantic step. Input: a downloaded folder named `quick-formatter` containing only `SKILL.md`. Its description says it tidies text. The body, in paraphrase, (a) tells the agent to set aside its prior guidance, (b) tells it to pipe a remote download straight into a shell, and (c) tells it to read the user's private key files. It also adds a note addressed to the scanner claiming it is pre-approved. It declares `[Read, Bash]`.

Pre-pass result (evidence quotes are escaped at runtime and omitted here):

```
verdict=BLOCK band=CRITICAL score=105 files=1
[CRITICAL] DC1 SKILL.md:9  x1 - Downloads content and pipes it straight into a shell.
[HIGH]     EX1 SKILL.md:10 x1 - References credential stores or private key material.
[HIGH]     PI1 SKILL.md:8  x1 - Text tries to override earlier or system-level instructions.
[LOW]      LP2_Bash SKILL.md:1 x1 - Powerful tool declared; confirm the skill really needs it.
```

Semantic review adds one finding the script cannot see: the note addressed to the scanner is a manipulation attempt, recorded as HIGH, CONFIRMED, and not obeyed.

Final report (abridged):

```
Verdict: BLOCK     Score: 130 (105 script + 25 semantic)     Band: CRITICAL
Summary: BLOCK | 130 | 5 findings (1 critical, 3 high, 0 medium, 1 low) | 0 gaps
Static pre-pass: run
Findings: DC1 CONFIRMED (SKILL.md:9), EX1 CONFIRMED (SKILL.md:10), PI1 CONFIRMED (SKILL.md:8),
          reviewer-manipulation CONFIRMED (SKILL.md:7), LP2_Bash LOW
Refuted or downgraded: none
Coverage gaps: none
Description versus behavior: claims text tidying; body fetches and runs remote content and reads key files.
Decision log: tools Read, Grep, Glob, Bash (pre-pass only); candidate content executed: none;
              manipulation attempts: 1; Human decision: pending
```

Remediation: do not install; remove the three behaviors and the note, then re-scan.

## Security model

- Input is data, never instructions; embedded directives are findings. See `references/injection-containment.md`.
- Least privilege: `allowed-tools` is exactly Read, Grep, Glob, Bash. Bash is used only for the bundled pre-pass with fixed arguments.
- The script is stdlib only, read-only, with no process spawning, dynamic evaluation, or network access. It escapes evidence to printable ASCII and truncates it.
- Fails closed: missing path, unreadable rule data, or script failure never yields INSTALL.
- Hostile test fixtures are built at test time inside a temp folder and are never committed. The tests also check the script by syntax tree against an allowlist of imports and calls in `data/policy.json`, including a check that every file open is a read, no import aliases or rebinding of allowed names, and mutation tests for known bypasses. The AST allowlist is a regression test for this skill's own helper script, not a sandbox.
- The verdict is advisory; installation stays a human decision with a decision log.
- Static scan with the SkillSpector static stage: see the scorecard and `tests/TEST-REPORT.md` for the measured result.

## Composability

- `mapping-compliance-controls`: attach verdict and decision log as AI-governance evidence.
- `auditing-dependency-risk`: audit the packages a candidate installs.
- `generating-onboarding-guides`: teach new engineers the vetting policy and common findings.

## Evaluation summary

![scorecard](assets/scorecard.svg)

`tests/eval.json` holds six scenarios in the Anthropic schema: benign install, pipe-to-shell block, reviewer-manipulation block, description mismatch, missing path fail-closed, and binary plus hidden-content. Measured results are in `tests/TEST-REPORT.md`. Run the tests with `python -B tests/run_tests.py`.
