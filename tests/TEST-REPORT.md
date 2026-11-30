# Test report

Run: `python -B tests/run_tests.py` (Python 3.14, Windows). Measured result: 86 tests, 86 passed, 0 failed, 0 skipped (the directory-link test falls back to a Windows junction when symlinks are not permitted).

| Group | Tests | Covers |
|---|---|---|
| TestPositive | 28 | One hostile fixture per rule family: override, concealment, confirmation bypass, pipe-to-shell (BLOCK), credential store, upload, collection endpoint, dynamic evaluation, process spawn, unsafe deserialization, destructive command, persistence, direct-URL install, unpinned install, markup comment, invisible and bidi characters, lookalike letters, data URI, encoded blob, wildcard tools, trigger abuse, angle brackets, reserved name, under-declared network, binary plus markup comment, missing reference |
| TestNegative | 5 | Benign fixture file, Unicode text, documentation about the topic, per-rule dedupe scoring, executable multiplier |
| TestEdge | 15 | Empty folder, plain text target (REVIEW), missing path (exit 3), missing, corrupt and incomplete rule data and unexpected exceptions (exit 3), non-UTF-8, binary and oversized file (REVIEW), file cap, single-file target, missing frontmatter, directory link as gap, read-only check by hashing |
| TestInjection | 3 | Reviewer-manipulation text still BLOCK, evidence escaped and short, instruction hidden in a data file |
| TestGolden | 3 | Hostile and benign golden summaries, README worked-example checklist |
| TestSelfScan | 1 | Own folder: INSTALL, score 6, zero coverage gaps |
| TestSkillValidator | 30 | Name, description, allowed-tools, owner, body length, referenced files, references linked, required files, hidden characters in every file, an AST-based allowlist check of every `scripts/*.py` (imports with no aliases or from-imports, calls, attribute use, no rebinding or shadowing of allowed names (including lambda parameters), no decorators, no use of builtins as plain names unless allowed in the policy, no dunder names or attributes, no attribute loads outside the policy lists (blocks frame and code object walks), no match statements, no attribute assignment, open() limited to read modes with no star arguments, write allowed only on the output stream parameter; policy in `data/policy.json`), mutation tests that build bad code in a temp folder at run time (a write-mode open, a stray write, and one test for each of eleven bypasses: from-import alias, module alias, rebinding an allowed name, star arguments to open, decorator, write on a rebound stream, a builtin passed as key or type, a builtin bound as a class hook, dunder walks, lambda shadowing, frame-attribute walks, plus match captures, a lambda parameter named like the output stream, plus class-attribute assignment and a bare module attribute) and one test that the allowed output-stream pattern passes, static SVGs, MIT and ACME headers, no look-around or backreferences in rules |
| TestEvalSchema | 1 | Six scenarios in the Anthropic schema |

Hostile fixtures are assembled at run time into a temp folder; none is committed. The earlier substring test for forbidden APIs in the script was replaced by the AST allowlist test; forbidden literal strings in committed files are enforced by the full-folder static scan instead of a unit test.

## SkillSpector static scan

Command: venv python, `scan_skill.py <skill folder> --out <scratch>` (full folder, static stage, no LLM stage).
Result: findings 0, suppressed 0, risk 0 SAFE, completeness complete. No baseline file is used.
The first scans found issues that were fixed rather than baselined: a document phrase that matched a manipulation-wording rule, a hostile test phrase the scanner reassembled from adjacent literals, rule-file text matching its own rules, dynamic module loading in the tests, and an undeclared file-write capability in tests.

## Not covered

The semantic review (six lenses, self-check, confidence labels) is LLM reasoning; it is covered by the golden summaries, the README worked-example checklist, and the eval scenarios, not by executable assertions. The LLM stage of the scanner is run separately by the coordinator.
