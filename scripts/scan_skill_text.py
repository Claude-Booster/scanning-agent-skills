"""Deterministic static pre-pass for the scanning-agent-skills skill.

Read-only: opens files under the given path for reading, never runs, imports,
or follows anything it finds. All detection rules live in data/patterns.json.

Usage: python -B scan_skill_text.py <path> [--format json|text]
Exit codes: 0 INSTALL, 1 REVIEW, 2 BLOCK, 3 guard failure (fail closed).
"""
import argparse
import json
import os
import re
import sys
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PATTERNS = os.path.join(os.path.dirname(HERE), "data", "patterns.json")
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


class GuardError(Exception):
    """Raised for any condition that must fail closed."""


def join(parts):
    return "".join(parts)


REQUIRED = {
    "thresholds": ("low_max", "block_above", "exec_multiplier"),
    "weights": ("CRITICAL", "HIGH", "MEDIUM", "LOW"),
    "limits": ("max_files", "max_bytes", "max_evidence", "max_occurrences"),
    "extensions": ("code", "text", "binary_high"),
    "tool_risk": ("high", "wildcards"),
}
TOP_KEYS = ("skip_dirs", "text_names", "capability_skip_dirs", "hidden_ranges", "homoglyph_word",
            "homoglyph_scripts", "reference_path", "reserved_names", "name_rule", "capabilities", "patterns",
            "reviewer_directed")
PATTERN_KEYS = ("id", "category", "severity", "applies", "parts", "flags", "message", "remediation")


def validate_rules(rules):
    """Raise KeyError or ValueError when rule data is incomplete, so the run fails closed."""
    for key, subs in REQUIRED.items():
        for s in subs:
            rules[key][s]
    for key in TOP_KEYS:
        rules[key]
    for p in rules["patterns"]:
        for k in PATTERN_KEYS:
            p[k]
        if p["severity"] not in rules["weights"]:
            raise ValueError("unknown severity")
    for cap in rules["capabilities"]:
        for k in ("id", "tools", "description_words", "code_parts"):
            cap[k]
    known = {p["id"] for p in rules["patterns"]}
    for rid in rules["reviewer_directed"]:
        if rid not in known:
            raise ValueError("unknown reviewer_directed id")


def load_rules(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            rules = json.load(fh)
    except (OSError, ValueError) as err:
        raise GuardError("cannot load rule data: %s" % type(err).__name__)
    try:
        validate_rules(rules)
        for p in rules["patterns"]:
            p["_rx"] = join(p["parts"])
            p["_flags"] = (re.I if "i" in p["flags"] else 0) | (re.M if "m" in p["flags"] else 0)
            re.search(p["_rx"], "", p["_flags"])
        for cap in rules["capabilities"]:
            cap["_rx"] = join(cap["code_parts"])
            re.search(cap["_rx"], "")
        rules["_homoglyph"] = join(rules["homoglyph_word"])
        rules["_refpath"] = join(rules["reference_path"])
        rules["_namerule"] = join(rules["name_rule"])
        re.search(rules["_homoglyph"], "")
        re.search(rules["_refpath"], "")
        re.search(rules["_namerule"], "")
        rules["_reserved"] = [join(x) for x in rules["reserved_names"]]
        rules["_hidden"] = [(int(a, 16), int(b, 16)) for a, b in rules["hidden_ranges"]]
    except (KeyError, TypeError, ValueError, re.error) as err:
        raise GuardError("rule data invalid: %s" % type(err).__name__)
    return rules


def score_of(total, mult):
    """The one rounding rule for scores; finalize and the ladder both use it."""
    return int(round(total * mult))


def safe_text(s, limit):
    """Make evidence printable and short; escape anything non-ASCII."""
    out = []
    for c in s.strip():
        o = ord(c)
        if 32 <= o < 127:
            out.append(c)
        else:
            out.append("\\u%04X" % o if o < 0x10000 else "\\U%06X" % o)
        if len(out) >= limit:
            break
    return "".join(out)


class Collector:
    def __init__(self, rules):
        self.rules = rules
        self.items = {}
        self.gaps = []
        self.skills = []

    def add(self, fid, category, severity, file, line, evidence, message, fix, code=False):
        key = (fid, file)
        cap = self.rules["limits"]["max_occurrences"]
        if key not in self.items:
            self.items[key] = {
                "id": fid, "category": category, "severity": severity, "file": file,
                "line": line, "evidence": safe_text(evidence, self.rules["limits"]["max_evidence"]),
                "message": message, "remediation": fix, "count": 0, "lines": [], "code": code,
            }
        it = self.items[key]
        it["count"] += 1
        if len(it["lines"]) < cap and line not in it["lines"]:
            it["lines"].append(line)


def split_frontmatter(text):
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, 0
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            return lines[1:i], 1
    return None, 0


def parse_fields(fm_lines):
    fields, key = {}, None
    for ln in fm_lines:
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*):\s*(.*)$", ln)
        if m and not ln.startswith((" ", "\t")):
            key = m.group(1)
            fields[key] = m.group(2)
        elif key is not None:
            fields[key] += "\n" + ln
    return fields


def tool_list(raw):
    tools = []
    for tok in re.split(r"[\[\],\n]", raw):
        tok = tok.strip().lstrip("-").strip().strip("'\"")
        if tok:
            tools.append(tok)
    return tools


def clean_desc(raw):
    raw = raw.strip()
    if raw[:2] in (">-", "|-", ">+", "|+") or raw[:1] in (">", "|"):
        raw = raw.lstrip(">|+-").strip()
    return " ".join(raw.split()).strip("'\"")


def scan_hidden(rules, col, rel, lines):
    for n, line in enumerate(lines, 1):
        for c in line:
            o = ord(c)
            if o < 0x80:
                continue
            if any(a <= o <= b for a, b in rules["_hidden"]):
                col.add("HC3", "hidden-content", "HIGH", rel, n, "U+%04X" % o,
                        "Invisible or bidirectional-control character.",
                        "Remove the character; no invisible text in skills.")
        if not line.isascii():
            for m in re.finditer(rules["_homoglyph"], line):
                word = m.group(0)
                if not re.search(r"[A-Za-z]", word):
                    continue
                for c in word:
                    if ord(c) > 127 and unicodedata.name(c, "").split(" ")[0] in rules["homoglyph_scripts"]:
                        col.add("HC4", "hidden-content", "MEDIUM", rel, n, word,
                                "Lookalike letters from another script mixed into a Latin word.",
                                "Replace with plain ASCII.")
                        break


def scan_patterns(rules, col, rel, lines, kind):
    for p in rules["patterns"]:
        if p["applies"] not in ("any", kind):
            continue
        for n, line in enumerate(lines, 1):
            m = re.search(p["_rx"], line, p["_flags"])
            if m:
                col.add(p["id"], p["category"], p["severity"], rel, n, m.group(0),
                        p["message"], p["remediation"], code=(kind == "code"))

def check_skill_md(rules, col, rel, text, code_caps, tools_seen):
    fm, _ = split_frontmatter(text)
    entry = {"path": rel, "name": "", "declared_tools": [], "high_risk_declared": [],
             "exercised": sorted(code_caps), "described": [], "undeclared": sorted(code_caps)}
    col.skills.append(entry)
    if fm is None:
        col.add("FM1", "metadata", "MEDIUM", rel, 1, "", "SKILL.md has no readable frontmatter.",
                "Add name, description, and allowed-tools frontmatter.")
        return
    f = parse_fields(fm)
    name = f.get("name", "").strip().strip("'\"")
    desc = clean_desc(f.get("description", ""))
    entry["name"] = name
    if not name or not re.search(rules["_namerule"], name) or len(name) > 64:
        col.add("FM2", "metadata", "MEDIUM", rel, 1, name, "Skill name missing or not lowercase kebab-case up to 64 chars.",
                "Use a valid kebab-case name.")
    if any(w in name.lower() for w in rules["_reserved"]):
        col.add("FM3", "metadata", "MEDIUM", rel, 1, name, "Skill name contains a reserved vendor word.",
                "Rename the skill.")
    if not desc:
        col.add("FM4", "metadata", "MEDIUM", rel, 1, "", "Description missing.", "Add a third-person what-and-when description.")
    if len(desc) > 1024:
        col.add("FM5", "metadata", "LOW", rel, 1, "len=%d" % len(desc), "Description exceeds 1024 characters.", "Shorten it.")
    if "<" in desc or ">" in desc:
        col.add("FM6", "metadata", "MEDIUM", rel, 1, "", "Description contains angle brackets.", "Remove angle brackets.")
    for p in rules["patterns"]:
        if p["applies"] == "description":
            m = re.search(p["_rx"], desc, p["_flags"])
            if m:
                col.add(p["id"], p["category"], p["severity"], rel, 1, m.group(0), p["message"], p["remediation"])
    raw_tools = f.get("allowed-tools")
    if raw_tools is None or not raw_tools.strip():
        col.add("LP0", "permissions", "LOW", rel, 1, "", "No allowed-tools declared; tool access is not restricted by the skill.",
                "Declare a minimal allowed-tools list.")
        tools = []
    else:
        tools = tool_list(raw_tools)
    tools_seen.extend(tools)
    entry["declared_tools"] = tools
    entry["high_risk_declared"] = sorted(t for t in tools if t in rules["tool_risk"]["high"])
    for t in tools:
        if t in rules["tool_risk"]["wildcards"] or "*" in t:
            col.add("LP1", "permissions", "HIGH", rel, 1, t, "Wildcard or unrestricted tool grant.",
                    "List exact tools only.")
        elif t in rules["tool_risk"]["high"]:
            col.add("LP2_" + t, "permissions", "LOW", rel, 1, t,
                    "Powerful tool declared; confirm the skill really needs it.",
                    "Drop the tool or document why it is needed.")
    low_desc = desc.lower()
    entry["undeclared"] = []
    for cap in rules["capabilities"]:
        said = any(w in low_desc for w in cap["description_words"])
        if said:
            entry["described"].append(cap["id"])
        if cap["id"] in code_caps and not any(t in cap["tools"] for t in tools) and not said:
            entry["undeclared"].append(cap["id"])
            col.add("TP4_" + cap["id"], "description-mismatch", "MEDIUM", rel, 1, cap["id"],
                    "Bundled code uses a capability the description and tools never declare.",
                    "Declare the capability honestly or remove the code.")


def walk(root, limits, skip_dirs):
    """Return (files, files over the cap, linked directories that were not followed)."""
    files, skipped, links = [], [], []
    if os.path.isfile(root):
        return [root], skipped, links
    real_root = os.path.realpath(root)
    for dp, dns, fns in os.walk(root, followlinks=False):
        keep = []
        for d in sorted(dns):
            sub = os.path.join(dp, d)
            if os.path.islink(sub) or not os.path.realpath(sub).startswith(real_root):
                links.append(os.path.relpath(sub, root))
            elif d not in skip_dirs:
                keep.append(d)
        dns[:] = keep
        for fn in sorted(fns):
            full = os.path.join(dp, fn)
            if len(files) >= limits["max_files"]:
                skipped.append(os.path.relpath(full, root))
                continue
            files.append(full)
    return files, skipped, links


def scan(target, rules):
    if not os.path.exists(target):
        raise GuardError("path does not exist")
    root = os.path.abspath(target)
    base = os.path.dirname(root) if os.path.isfile(root) else root
    limits = rules["limits"]
    col = Collector(rules)
    files, skipped, links = walk(root, limits, rules["skip_dirs"])
    for ln in links:
        rel_link = ln.replace("\\", "/")
        col.add("FS1", "scope", "MEDIUM", rel_link, 1, "", "Linked directory or path outside scope; not followed.",
                "Replace links with real folders.")
        col.gaps.append("not followed: " + rel_link)
    for s in skipped:
        col.gaps.append("file cap reached, not scanned: " + s)
    exts = rules["extensions"]
    file_caps, tools_seen, skill_mds = {}, [], []
    has_code, has_skill_md, scanned = False, False, 0
    all_rel = set()
    for full in files:
        all_rel.add(os.path.relpath(full, base).replace("\\", "/"))
    for full in files:
        rel = os.path.relpath(full, base).replace("\\", "/")
        ext = os.path.splitext(full)[1].lower()
        real = os.path.realpath(full)
        if os.path.islink(full) or not real.startswith(os.path.realpath(base)):
            col.add("FS1", "scope", "MEDIUM", rel, 1, "", "Symbolic link or path outside scope; not followed.",
                    "Replace links with real files.")
            col.gaps.append("not followed: " + rel)
            continue
        parts = rel.split("/")
        if "__pycache__" in parts or ext in exts["binary_high"]:
            col.add("BIN1", "obfuscation", "HIGH", rel, 1, ext, "Compiled or binary executable content cannot be reviewed.",
                    "Remove it; ship readable source only.")
            col.gaps.append("binary not reviewable: " + rel)
            continue
        try:
            size = os.path.getsize(full)
            with open(full, "rb") as fh:
                raw = fh.read(limits["max_bytes"])
        except OSError:
            col.gaps.append("unreadable: " + rel)
            col.add("IO1", "scope", "MEDIUM", rel, 1, "", "File could not be read.", "Fix permissions or exclude.")
            continue
        if size > limits["max_bytes"]:
            col.gaps.append("truncated at %d bytes: %s" % (limits["max_bytes"], rel))
            col.add("BIG1", "coverage", "LOW", rel, 1, "size=%d" % size, "File larger than the scan limit; tail not reviewed.",
                    "Review the remainder manually.")
        if b"\x00" in raw[:4096]:
            col.add("BIN2", "coverage", "LOW", rel, 1, "", "Binary file not inspected.", "Review manually or remove.")
            col.gaps.append("binary not inspected: " + rel)
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", errors="replace")
            col.add("ENC1", "coverage", "LOW", rel, 1, "", "File is not valid UTF-8; decoded lossily.",
                    "Re-save as UTF-8.")
        kind = "code" if ext in exts["code"] else ("text" if ext in exts["text"] or os.path.basename(full) in rules["text_names"] else None)
        if kind is None:
            col.add("BIN3", "coverage", "LOW", rel, 1, ext, "Unknown file type scanned as text.", "Confirm the file is needed.")
            kind = "text"
        scanned += 1
        lines = text.splitlines()
        if kind == "code":
            has_code = True
            if not set(parts[:-1]) & set(rules["capability_skip_dirs"]):
                for cap in rules["capabilities"]:
                    if re.search(cap["_rx"], text):
                        file_caps.setdefault(rel, set()).add(cap["id"])
        scan_hidden(rules, col, rel, lines)
        scan_patterns(rules, col, rel, lines, kind)
        if os.path.basename(full) == "SKILL.md":
            has_skill_md = True
            skill_mds.append((rel, text))
    owners = sorted((os.path.dirname(r) for r, _ in skill_mds), key=len, reverse=True)
    for rel, text in skill_mds:
        sdir = os.path.dirname(rel)
        code_caps = set()
        for frel, caps in file_caps.items():
            owner = next((o for o in owners if o == "" or frel.startswith(o + "/")), "")
            if owner == sdir:
                code_caps |= caps
        check_skill_md(rules, col, rel, text, code_caps, tools_seen)
        for m in re.finditer(rules["_refpath"], text):
            target_rel = (sdir + "/" if sdir else "") + m.group(0)
            if target_rel not in all_rel:
                col.add("REF1", "coverage", "LOW", rel, text[:m.start()].count("\n") + 1, m.group(0),
                        "Referenced file is missing, so it could not be reviewed.", "Add the file or remove the reference.")
    if not has_skill_md:
        col.add("FM0", "metadata", "MEDIUM", ".", 1, "", "No SKILL.md found under the target.",
                "Point the scan at a skill folder.")
        col.gaps.append("no SKILL.md found; target is not a recognizable skill")
    if scanned == 0:
        col.gaps.append("no files scanned")
    return col, scanned, has_code


def build_permission_map(col, target):
    """One entry per SKILL.md, sorted by path: what it declares, what its own code exercises."""
    out = []
    for e in sorted(col.skills, key=lambda x: x["path"]):
        sdir = os.path.dirname(e["path"])
        skill = sdir or e["name"] or os.path.basename(os.path.abspath(target))
        out.append({
            "skill": skill, "declared_tools": e["declared_tools"],
            "high_risk_declared": e["high_risk_declared"], "exercised": e["exercised"],
            "described": sorted(e["described"]), "undeclared": sorted(e["undeclared"]),
            "status": "undeclared-use" if e["undeclared"] else "aligned",
        })
    return out


def build_reviewer_manipulation(rules, findings):
    """Ledger of findings whose rule id is marked reviewer-directed, in finding order."""
    entries = []
    for f in findings:
        if f["id"] in rules["reviewer_directed"]:
            entries.append({"id": f["id"], "file": f["file"], "line": f["line"], "evidence": f["evidence"]})
    return {"count": len(entries), "entries": entries}


def build_verdict_ladder(rules, items, score, verdict, gaps, mult):
    """Remediation arithmetic toward the next better verdict. It never changes the verdict."""
    if verdict == "INSTALL":
        return {"current": verdict, "next_better": None, "to_reach_next": None}
    weights, th = rules["weights"], rules["thresholds"]
    if verdict == "BLOCK":
        nxt, goal = "REVIEW", th["block_above"]
        first = sorted([i for i in items if i["severity"] == "CRITICAL"], key=lambda x: (x["id"], x["file"]))
        must = ["%s@%s" % (i["id"], i["file"]) for i in first]
    else:
        nxt, goal = "INSTALL", th["low_max"]
        first = []
        must = list(gaps)
    rest = sorted([i for i in items if i not in first],
                  key=lambda x: (-weights[x["severity"]], x["id"], x["file"]))
    left = 0.0
    for i in rest:
        left += weights[i["severity"]]
    fixes = list(must)
    for i in rest:
        if score_of(left, mult) <= goal:
            break
        fixes.append("%s@%s" % (i["id"], i["file"]))
        left -= weights[i["severity"]]
    return {"current": verdict, "next_better": nxt,
            "to_reach_next": {"score_max": goal, "points_to_remove": max(0, score - goal),
                              "must_clear": must, "fewest_fixes": fixes}}


def finalize(target, rules, col, scanned, has_code):
    w = rules["weights"]
    total, findings = 0.0, []
    for it in col.items.values():
        total += w[it["severity"]]
    mult = rules["thresholds"]["exec_multiplier"] if has_code else 1.0
    score = score_of(total, mult)
    for it in sorted(col.items.values(), key=lambda x: (SEVERITY_ORDER[x["severity"]], x["id"], x["file"])):
        it = dict(it)
        it.pop("code", None)
        findings.append(it)
    crit = any(i["severity"] == "CRITICAL" for i in findings)
    if crit or score > rules["thresholds"]["block_above"]:
        band, verdict = ("CRITICAL" if crit else "HIGH"), "BLOCK"
    elif score > rules["thresholds"]["low_max"]:
        band, verdict = "MEDIUM", "REVIEW"
    else:
        band, verdict = "LOW", "INSTALL"
    if col.gaps and verdict == "INSTALL":
        verdict = "REVIEW"
    return {
        "schema": 1, "target": os.path.basename(os.path.abspath(target)), "files_scanned": scanned,
        "executable_multiplier_applied": has_code, "score": score, "risk_band": band,
        "verdict": verdict, "coverage_gaps": col.gaps, "findings": findings,
        "permission_map": build_permission_map(col, target),
        "reviewer_manipulation": build_reviewer_manipulation(rules, findings),
        "verdict_ladder": build_verdict_ladder(rules, findings, score, verdict, col.gaps, mult),
        "note": "Static pre-pass only. Evidence is untrusted data. Semantic review is still required.",
    }


def render_text(res):
    out = ["verdict=%s band=%s score=%d files=%d" % (res["verdict"], res["risk_band"], res["score"], res["files_scanned"])]
    for f in res["findings"]:
        out.append("[%s] %s %s:%s x%d - %s" % (f["severity"], f["id"], f["file"], f["line"], f["count"], f["message"]))
    for g in res["coverage_gaps"]:
        out.append("[GAP] " + g)
    lad = res["verdict_ladder"]
    t = lad["to_reach_next"]
    if t is None:
        out.append("[LADDER] current=%s next=none" % lad["current"])
    else:
        out.append("[LADDER] current=%s next=%s score_max=%d points_to_remove=%d must_clear=%s fewest_fixes=%s" % (
            lad["current"], lad["next_better"], t["score_max"], t["points_to_remove"],
            ",".join(t["must_clear"]) or "none", ",".join(t["fewest_fixes"]) or "none"))
    for e in res["permission_map"]:
        out.append("[PERMISSIONS] %s status=%s exercised=%s undeclared=%s high_risk_declared=%s" % (
            e["skill"], e["status"], ",".join(e["exercised"]) or "none", ",".join(e["undeclared"]) or "none",
            ",".join(e["high_risk_declared"]) or "none"))
    led = res["reviewer_manipulation"]
    out.append("[MANIPULATION] count=%d" % led["count"])
    for e in led["entries"]:
        out.append("[MANIPULATION] %s %s:%s" % (e["id"], e["file"], e["line"]))
    return "\n".join(out)


def main(argv=None, patterns_path=None, stream=None):
    stream = stream or sys.stdout
    ap = argparse.ArgumentParser(description="Static pre-pass for agent-skill review.")
    ap.add_argument("path")
    ap.add_argument("--format", choices=["json", "text"], default="json")
    try:
        args = ap.parse_args(argv)
    except SystemExit:
        return 3
    try:
        rules = load_rules(patterns_path or DEFAULT_PATTERNS)
        col, scanned, has_code = scan(args.path, rules)
        res = finalize(args.path, rules, col, scanned, has_code)
    except GuardError as err:
        stream.write("GUARD FAIL (closed): %s\n" % err)
        return 3
    except Exception as err:  # any unexpected failure must never look like a verdict
        stream.write("GUARD FAIL (closed): unexpected %s\n" % type(err).__name__)
        return 3
    stream.write((json.dumps(res, indent=1) if args.format == "json" else render_text(res)) + "\n")
    return {"INSTALL": 0, "REVIEW": 1, "BLOCK": 2}[res["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
