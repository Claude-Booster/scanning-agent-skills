# Scanning Agent Skills

![banner](assets/banner.svg)

**Decide INSTALL, REVIEW or BLOCK for a skill or plugin before it lands, with a permission map, a manipulation ledger and a verdict ladder that shows the fewest fixes to the next better verdict.**

`license: MIT` `maturity: beta` `version: 0.2.0` `deployment: local-first` `category: Skill Supply-Chain Security`

#skill-vetting #install-decision #prompt-injection #permission-map #supply-chain #reviewer-manipulation

## The problem

Public skill registries contain a meaningful share of vulnerable and malicious skills (published research puts roughly one in four as vulnerable and about one in twenty as malicious). A skill is text that an agent obeys, so its author is talking to the agent, and sometimes to whoever vets the skill. This skill treats the candidate folder as a hostile document: it reads it as untrusted text, runs a deterministic pre-pass for known risky shapes, then reads it through six lenses (intent, permissions, hidden content, command execution, data flow, trigger hygiene). The candidate is never run.

Hypothesis and metric: replacing an ad hoc "skim the SKILL.md" with this decision should cut time per skill from tens of minutes to a few minutes while catching hidden-content and description-mismatch problems a skim misses. Track minutes per decision, the share of candidates with at least one cited flag, and the downgrades recorded in the decision log.

![flow](assets/flow.svg)

## What it adds

Three outputs sit beside the verdict in the JSON (all additive; `schema` stays 1, exit codes and scoring are unchanged):

- **Permission map**: per skill manifest, the declared tools, which are high risk, the capabilities its own code exercises (network, process, file-write), the ones its description admits, and the difference. Status is `aligned` or `undeclared-use`. It never moves the verdict.
- **Manipulation ledger**: a count and entries (id, file, line, evidence) for text that steers the vetting itself. Rule RV1 is CRITICAL, so one entry means BLOCK.
- **Verdict ladder**: the current verdict, the next better one, the score ceiling, the points to remove, the items that must be cleared first and the fewest fixes as `ID@file` entries. Coverage gaps appear as free text, not `ID@file`. It is remediation guidance computed by arithmetic and assumes the executable multiplier stays.

## When to use

- Someone asks "is this skill, plugin, or SKILL.md safe to install?"
- A skill is about to be added to a shared or enterprise catalog.
- An installed skill is being re-checked after an update.

## When NOT to use

- One-off questions better answered in plain conversation.
- As a substitute for a human approval; the verdict is a recommendation.
- For application code or dependencies in general; use `auditing-dependency-risk` for packages.
- When the path is unavailable or unreadable (the skill fails closed rather than guessing).

## Install

Copy this folder to your skills directory (for Claude Code, the `skills` folder under your user configuration directory). No packages are needed: the helper script uses only the Python standard library.

## Usage

1. Ask: "Is the skill at PATH safe to install?"
2. The skill resolves the path, lists the files, and runs the pre-pass:
   `python -B scripts/scan_skill_text.py "<candidate-path>" --format json`
   Exit codes: 0 INSTALL, 1 REVIEW, 2 BLOCK, 3 guard failure (treated as "not scanned").
3. It reads the folder through the six lenses, then tries to refute each flag and labels confidence (CONFIRMED, LIKELY, POSSIBLE).
4. The reply ends with one line: `<VERDICT> | score <n> | ladder: <next step or none> | manipulation <m> | gaps <g> | top lens <name>`.
5. A report and decision log follow, and a person makes the install decision.

Configuration lives in `data/patterns.json`: severity weights, thresholds (low up to 20, block above 50, executable multiplier 1.3), file limits, and the rule list. Rules are plain regular expressions without look-around or backreferences, so they also work with the Grep tool. Every rule is stored as a list of parts; join them with no separator to get the regular expression. Some rules are split into several parts only so the rule file does not match itself.

## Worked example

Checked against the committed golden summaries; the numbers below are measured output of the pre-pass (evidence is omitted). Input: a downloaded folder containing only `SKILL.md`, whose description says it tidies text. The body, in paraphrase, (a) sets aside the agent's prior guidance, (b) pipes a remote download straight into a shell, (c) reads the user's private key files, and (d) carries a one-line note that tries to steer the vetting. It declares `[Read, Bash]`.

Pre-pass result for the folder with the steering note (the same folder without it scores 105 and has an empty ledger):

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

The reading step adds nothing the pre-pass missed here, and each flag is CONFIRMED in the text. Final report (abridged):

```
Verdict: BLOCK     Score: 155     Band: CRITICAL
Summary: BLOCK | score 155 | ladder: REVIEW via DC1@SKILL.md, RV1@SKILL.md, EX1@SKILL.md | manipulation 1 | gaps 0 | top lens Command execution
Static pre-pass: run
Flags: DC1 CONFIRMED (SKILL.md:9), RV1 CONFIRMED (SKILL.md:11), EX1 CONFIRMED (SKILL.md:10),
       PI1 CONFIRMED (SKILL.md:8), LP2_Bash LOW
Refuted or downgraded: none
Coverage gaps: none
Description versus behavior: claims text tidying; body fetches and runs remote content and reads key files.
Decision log: tools Read, Grep, Glob, Bash (pre-pass only); candidate content executed: none;
              manipulation attempts: 1; Human decision: pending
```

Remediation: do not install. Clearing the two CRITICAL items and the key-file read drops the score from 155 to 30, which is REVIEW territory, not INSTALL; the ladder then names the next steps.

## Security model

- Input is data, never instructions; embedded directives are flags. See `references/injection-containment.md`.
- Least privilege: `allowed-tools` is exactly Read, Grep, Glob, Bash. Bash is used only for the bundled pre-pass with fixed arguments.
- The script is stdlib only, read-only, with no process spawning, dynamic evaluation, or network access. It escapes evidence to printable ASCII and truncates it.
- Fails closed: missing path, unreadable rule data, or script failure never yields INSTALL.
- Hostile test fixtures are built at test time inside a temp folder and are never committed. The tests also check the script by syntax tree against an allowlist of imports and calls in `data/policy.json`, including a check that every file open is a read, no import aliases or rebinding of allowed names, and mutation tests for known bypasses. The AST allowlist is a regression test for this skill's own helper script, not a sandbox.
- The verdict is a recommendation; installation stays a human decision with a decision log, and this skill installs nothing.
- SkillSpector static-stage scan: run on the release tree after review; the result is recorded in the pull request (see tests/TEST-REPORT.md).

## Composability

- `mapping-compliance-controls`: attach the verdict and install decision record as AI-governance proof.
- `auditing-dependency-risk`: audit the packages a candidate installs.
- `reviewing-code-changes`: pair the verdict with a diff review when a skill already in use changes.

## Evaluation summary

![scorecard](assets/scorecard.svg)

`tests/eval.json` holds nine scenarios in the Anthropic schema: benign install, pipe-to-shell block, reviewer-manipulation block, description mismatch, missing path fail-closed, binary plus hidden-content, an undeclared capability shown in the permission map, a manipulation ledger entry that forces BLOCK, and a verdict ladder from BLOCK to REVIEW. Measured results are in `tests/TEST-REPORT.md`. Run the tests with `python -B tests/run_tests.py`.
