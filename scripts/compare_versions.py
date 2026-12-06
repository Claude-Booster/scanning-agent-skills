"""Update comparison for the scanning-agent-skills skill.

Reads two folders as text (an installed version and a candidate version) through the
bundled static pre-pass, compares the two results, and prints one decision to standard
output. It writes nothing, opens no network connection, starts no process, and never
runs, imports, or follows anything found in either folder.

Usage: python -B compare_versions.py <installed-path> <candidate-path> [--format json|text]
Exit codes: 0 PROCEED, 1 RE-REVIEW, 2 HOLD, 3 guard failure (fail closed). --help prints usage and exits 0.
"""
import argparse
import json
import os
import sys

import scan_skill_text

RANK = {"INSTALL": 0, "REVIEW": 1, "BLOCK": 2}
EXIT = {"PROCEED": 0, "RE-REVIEW": 1, "HOLD": 2}


def check_folder(path, label):
    """Return the absolute real path of a plain folder, or raise GuardError."""
    full = os.path.abspath(path)
    if not os.path.exists(full):
        raise scan_skill_text.GuardError(label + " path does not exist")
    if os.path.islink(full):
        raise scan_skill_text.GuardError(label + " path is a link")
    real = os.path.realpath(full)
    expected = os.path.join(os.path.realpath(os.path.dirname(full)), os.path.basename(full))
    if os.path.normcase(real) != os.path.normcase(expected):
        raise scan_skill_text.GuardError(label + " path resolves somewhere else (link or junction)")
    if not os.path.isdir(real):
        raise scan_skill_text.GuardError(label + " path is not a folder")
    return real


def check_pair(installed, candidate):
    """Both folders must be separate: not equal and not nested in each other."""
    a, b = os.path.normcase(installed), os.path.normcase(candidate)
    if a == b:
        raise scan_skill_text.GuardError("installed and candidate are the same folder")
    try:
        common = os.path.commonpath([a, b])
    except ValueError:  # different drives cannot be nested
        return
    if common == a or common == b:
        raise scan_skill_text.GuardError("one folder is inside the other")


def scan_one(path, rules):
    col, scanned, has_code = scan_skill_text.scan(path, rules)
    return scan_skill_text.finalize(path, rules, col, scanned, has_code)


def flag_keys(res):
    return {"%s@%s" % (f["id"], f["file"]) for f in res["findings"]}


def union(res, key):
    out = set()
    for entry in res["permission_map"]:
        out |= set(entry[key])
    return out


def manip_keys(res):
    return {(e["id"], e["file"], e["evidence"]) for e in res["reviewer_manipulation"]["entries"]}


def side(res):
    return {"verdict": res["verdict"], "score": res["score"], "flag_count": len(res["findings"])}


def compare(old, new):
    old_rank, new_rank = RANK[old["verdict"]], RANK[new["verdict"]]
    if (new_rank, new["score"]) > (old_rank, old["score"]):
        movement = "worse"
    elif (new_rank, new["score"]) < (old_rank, old["score"]):
        movement = "better"
    else:
        movement = "same"
    old_tools, new_tools = union(old, "declared_tools"), union(new, "declared_tools")
    added = sorted(new_tools - old_tools)
    risky = sorted(union(new, "high_risk_declared") - union(old, "high_risk_declared"))
    delta = {
        "added_tools": added,
        "removed_tools": sorted(old_tools - new_tools),
        "new_exercised_capabilities": sorted(union(new, "exercised") - union(old, "exercised")),
        "new_undeclared": sorted(union(new, "undeclared") - union(old, "undeclared")),
    }
    new_manip = len(manip_keys(new) - manip_keys(old))
    notes = []
    if old["coverage_gaps"]:
        notes.append("installed version not fully read: %d gap(s)" % len(old["coverage_gaps"]))
    if new["coverage_gaps"]:
        notes.append("candidate version not fully read: %d gap(s)" % len(new["coverage_gaps"]))
    if risky:
        notes.append("high-risk tool added: " + ",".join(risky))
    if new_manip:
        notes.append("candidate adds %d reviewer-directed text entr%s" % (new_manip, "y" if new_manip == 1 else "ies"))
    if new["verdict"] == "BLOCK":
        decision = "HOLD"
    elif new_manip > 0:
        decision = "HOLD"
    elif (new["verdict"] == "REVIEW" or movement == "worse" or risky or delta["new_undeclared"]
          or old["coverage_gaps"] or new["coverage_gaps"]):
        decision = "RE-REVIEW"
    else:
        decision = "PROCEED"
    notes.append("Static comparison only; a human decides the update.")
    return {
        "schema": 1,
        "installed": side(old), "candidate": side(new), "movement": movement,
        "permission_delta": delta,
        "new_flags": sorted(flag_keys(new) - flag_keys(old)),
        "resolved_flags": sorted(flag_keys(old) - flag_keys(new)),
        "new_manipulation": new_manip,
        "update_decision": decision, "notes": notes,
    }


def render_text(res):
    d = res["permission_delta"]
    out = ["decision=%s movement=%s" % (res["update_decision"], res["movement"])]
    for label, name in (("INSTALLED", "installed"), ("CANDIDATE", "candidate")):
        s = res[name]
        out.append("[%s] verdict=%s score=%d flags=%d" % (label, s["verdict"], s["score"], s["flag_count"]))
    for key in ("added_tools", "removed_tools", "new_exercised_capabilities", "new_undeclared"):
        out.append("[PERMISSIONS] %s=%s" % (key, ",".join(d[key]) or "none"))
    out.append("[FLAGS] new=%s" % (",".join(res["new_flags"]) or "none"))
    out.append("[FLAGS] resolved=%s" % (",".join(res["resolved_flags"]) or "none"))
    out.append("[MANIPULATION] new=%d" % res["new_manipulation"])
    for n in res["notes"]:
        out.append("[NOTE] " + n)
    return "\n".join(out)


def main(argv=None, patterns_path=None, stream=None):
    stream = stream or sys.stdout
    ap = argparse.ArgumentParser(description="Compare an installed agent skill with a candidate update.")
    ap.add_argument("installed")
    ap.add_argument("candidate")
    ap.add_argument("--format", choices=["json", "text"], default="json")
    raw = sys.argv[1:] if argv is None else argv
    if "-h" in raw or "--help" in raw:
        stream.write(ap.format_help())
        return 0
    try:
        args = ap.parse_args(raw)
    except SystemExit:
        return 3
    try:
        installed = check_folder(args.installed, "installed")
        candidate = check_folder(args.candidate, "candidate")
        check_pair(installed, candidate)
        rules = scan_skill_text.load_rules(patterns_path or scan_skill_text.DEFAULT_PATTERNS)
        res = compare(scan_one(installed, rules), scan_one(candidate, rules))
    except scan_skill_text.GuardError as err:
        stream.write("GUARD FAIL (closed): %s\n" % err)
        return 3
    except Exception as err:  # any unexpected failure must never look like a decision
        stream.write("GUARD FAIL (closed): unexpected %s\n" % type(err).__name__)
        return 3
    stream.write((json.dumps(res, indent=1) if args.format == "json" else render_text(res)) + "\n")
    return EXIT[res["update_decision"]]


if __name__ == "__main__":
    sys.exit(main())
