# Update check notes

Use these notes when a skill that is already installed is about to be replaced by a newer copy. The command is `python -B scripts/compare_versions.py "<installed-path>" "<candidate-path>" --format json` (or `--format text`).

## What the comparison does

It runs the same static pass on both folders, reads them as text only, runs neither, and writes nothing. It adds up what changed between the two results rather than judging the candidate alone.

## Reading the output

| Key | Meaning |
|---|---|
| `installed`, `candidate` | Verdict, score and flag count for each side |
| `movement` | better, same or worse, from the two scores and verdicts |
| `permission_delta` | Tools added or removed, capabilities newly exercised, and capabilities newly undeclared |
| `new_flags`, `resolved_flags` | `ID@file` entries that appeared or disappeared |
| `new_manipulation` | How many manipulation entries the candidate adds |
| `update_decision` | PROCEED, RE-REVIEW or HOLD |
| `notes` | Short remarks, for example that a side was not fully read |

## Decision and exit code

- HOLD (exit 2): the candidate verdict is BLOCK, or the manipulation count went up. Do not take the update.
- RE-REVIEW (exit 1): the candidate verdict is REVIEW, movement is worse, a high-risk tool is added, a new undeclared capability appears, or either side was not fully read. Read the changed files through the lenses before anyone approves.
- PROCEED (exit 0): none of the above. The permission map and the flag set did not get worse.
- Exit 3: a guard failure such as a missing path. There is no decision; read both folders by hand.

## After the script

Whatever the decision, read each changed file with the [lens checklist](semantic-review-checklist.md). A clean comparison cannot see problems the pre-pass has no rule for. The approval record still names a person.
