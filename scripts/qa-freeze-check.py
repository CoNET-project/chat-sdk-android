#!/usr/bin/env python3
"""Offline frozen-source gate. The only input is the inspected tree root."""
import argparse
import collections
import hashlib
import json
import os
import re
import sys

EXPECTED_PINS_SHA256 = "UNPINNED"
ALLOWED_SOURCESETS = {"main", "test", "androidTest", "sharedAcceptance", "testFixtures"}
COMMENT_PHRASES = [
    r"used by (?:the )?(?:unit )?tests?(?: only)?", r"for (?:the )?(?:unit )?tests?(?: only)?",
    r"for testing", r"tests?[\s-]+only", r"test[\s-]+(?:hooks?|seams?|helpers?|doubles?|convenience)",
    r"(?:only )?(?:set|called|replaced|injected) (?:by|in) (?:the )?(?:unit )?tests?",
    r"(?:unit )?tests? (?:replace|inject|override|set|shorten|reset|drive|move)",
    r"not called on the product path", r"production(?: code)? never (?:calls|sets) (?:this|it)",
    r"exists only in a test build", r"\(\s*tests?\s*(?:/\s*diagnostics)?\s*\)",
    r"diagnostics\s*/\s*tests?", r"tests?\s*/\s*diagnostics",
]
NEGATIVE_PHRASES = [r"no test seam", r"without test hooks", r"not a test seam", r"does not use test hooks"]
EXCLUDED_HOOKS = {
    "VoiceEntryPool.snapshot", "VoiceEntryPool.Snapshot", "VoiceEntryPool.transportFailCount",
    "VoiceEntryPool.coolRemainingMs", "VoiceEntryPool.isFullTableFallback", "VoiceV4Wire.clearBoundContext",
    "VoiceV4Wire.clearPeerRoutes", "VoiceV4Wire.relayNodeLoader", "VoiceV4Wire.relayRefreshOnce",
    "VoiceV4Wire.mailboxKeyLoader", "BeamioGuardianNodeWatch.resetForTests",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def tokenize_comments(text):
    """Yield comment text, offset and style while skipping quoted strings."""
    i, n = 0, len(text)
    while i < n:
        if text.startswith("//", i):
            end = text.find("\n", i)
            if end < 0:
                end = n
            yield text[i + 2:end], i, "line"
            i = end
        elif text.startswith("/*", i):
            start, depth, j = i, 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            yield text[start + 2:max(start + 2, j - 2)], start, "block"
            i = j
        elif text[i] in ('"', "'"):
            q = text[i]
            triple = q == '"' and text.startswith('"""', i)
            delim = '"""' if triple else q
            j = i + len(delim)
            while j < n:
                if text.startswith(delim, j):
                    j += len(delim)
                    break
                if not triple and text[j] == "\\":
                    j += 2
                else:
                    j += 1
            i = j
        else:
            i += 1


def code_only(text):
    chars = list(text)
    for comment, off, style in tokenize_comments(text):
        end = text.find("\n", off) if style == "line" else text.find("*/", off) + 2
        if end < 0:
            end = len(text)
        for k in range(off, end):
            if chars[k] != "\n":
                chars[k] = " "
    out = "".join(chars)
    # String literals are blanked to prevent name-like text being treated as a declaration/reference.
    for m in re.finditer(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', out, re.S):
        out = out[:m.start()] + re.sub(r"[^\n]", " ", out[m.start():m.end()]) + out[m.end():]
    return out


def normalized_comment(raw):
    raw = re.sub(r"^\s*\*\s?", "", raw, flags=re.M)
    return " ".join(raw.strip().split()).lower()


def files_under(root, prefix):
    base = os.path.join(root, prefix)
    found = []
    if not os.path.isdir(base):
        return found
    for dp, dirs, names in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(names):
            p = os.path.join(dp, name)
            if os.path.isfile(p):
                found.append(os.path.relpath(p, root).replace(os.sep, "/"))
    return found


def get_text(root, rel):
    with open(os.path.join(root, rel), "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def comment_hits(root):
    hits = []
    compiled = [re.compile(p, re.I) for p in COMMENT_PHRASES]
    negative = [re.compile(p, re.I) for p in NEGATIVE_PHRASES]
    for rel in files_under(root, "chat/src/main/"):
        if not rel.endswith((".kt", ".kts", ".java")):
            continue
        text = get_text(root, rel)
        for raw, off, _ in tokenize_comments(text):
            norm = normalized_comment(raw)
            if any(p.search(norm) for p in negative):
                continue
            for pat in compiled:
                if pat.search(norm):
                    line = text.count("\n", 0, off) + 1
                    hits.append({"id": "a:" + sha((rel + "\0" + norm).encode())[:16], "path": rel,
                                 "owner": "", "matched_phrase": pat.pattern, "norm_text_sha256": sha(norm.encode()),
                                 "norm_excerpt": norm[:180], "line": line})
                    break
    return hits


def declarations(root, prefix):
    """Conservative Kotlin top-level/type-body declaration extractor."""
    out = []
    for rel in files_under(root, prefix):
        if not rel.endswith(".kt"):
            continue
        text = get_text(root, rel)
        code = code_only(text)
        pkg = re.search(r"\bpackage\s+([\w.]+)", code)
        package = pkg.group(1) if pkg else ""
        # Record type declarations and their lexical body ranges.
        types = []
        for m in re.finditer(r"(?:(?:public|internal|private|protected|open|abstract|data|sealed|enum|annotation|value)\s+)*(class|object|interface)\s+([A-Za-z_]\w*)[^\n{]*\{", code):
            brace = code.find("{", m.start())
            depth, end = 1, brace + 1
            while end < len(code) and depth:
                if code[end] == "{": depth += 1
                elif code[end] == "}": depth -= 1
                end += 1
            types.append((brace, end, m.group(2), m.group(0)))
        # Remove type headers to avoid double-counting their class keyword as a function scope.
        for m in re.finditer(r"(?m)^([^\n;{}]*?)\b(internal|public|private|protected)?\s*(fun|val|var|typealias)\s+([A-Za-z_]\w*)", code):
            start, name = m.start(), m.group(4)
            line_start = code.rfind("\n", 0, start) + 1
            prefix_text = code[line_start:m.start(4)]
            if re.search(r"\b(fun|class|object|interface)\s+\w+.*\b(fun|val|var)\s*$", prefix_text):
                continue
            enclosing = [(b, e, n, h) for b, e, n, h in types if b < start < e]
            # Declarations inside function bodies are excluded by requiring top-level or direct type-body brace depth.
            segment_start = max([b + 1 for b, e, _, _ in enclosing] + [0])
            segment = code[segment_start:start]
            if segment.count("{") != segment.count("}"):
                continue
            owner_names = [x[2] for x in sorted(enclosing, key=lambda x: x[0])]
            kind = m.group(3)
            vis = m.group(2) or "public"
            header = code[line_start:code.find("\n", m.end()) if code.find("\n", m.end()) >= 0 else len(code)]
            raw_before = text[:line_start].rstrip()
            previous_line = raw_before.splitlines()[-1] if raw_before else ""
            annotation_prefix = text[line_start:start]
            if vis == "public" and any(re.search(r"\b(private|internal)\b", h[3]) for h in enclosing):
                vis = "internal"
            owner = ".".join([package] + owner_names) if package or owner_names else "<top>"
            params = ""
            if kind == "fun":
                paren = code.find("(", m.end())
                if paren >= 0 and paren < (code.find("{", m.end()) if "{" in code[m.end():] else len(code)):
                    depth, j = 1, paren + 1
                    while j < len(code) and depth:
                        if code[j] == "(": depth += 1
                        elif code[j] == ")": depth -= 1
                        j += 1
                    params = code[paren + 1:j - 1]
            sig = re.sub(r"\s+", " ", params.strip())
            out.append({"path": rel, "owner": owner, "symbol": name, "kind": kind, "visibility": vis,
                        "params": sig, "header": header.strip(), "offset": start,
                        "visible_for_testing": "VisibleForTesting" in annotation_prefix or "VisibleForTesting" in previous_line})
    return out


def reference_counts(root, decls):
    tests = []
    for p in ("chat/src/test/", "chat/src/androidTest/", "chat/src/sharedAcceptance/", "chat/src/testFixtures/"):
        tests.extend(files_under(root, p))
    prod = files_under(root, "chat/src/main/")
    contents = {p: code_only(get_text(root, p)) for p in prod + tests if p.endswith(".kt")}
    token_counts, write_counts = {}, {}
    token_re = re.compile(r"[A-Za-z_]\w*")
    write_re = re.compile(r"\b([A-Za-z_]\w*)\s*=(?!=)")
    for path, text in contents.items():
        token_counts[path] = collections.Counter(m.group(0) for m in token_re.finditer(text))
        write_counts[path] = collections.Counter(m.group(1) for m in write_re.finditer(text))
    for d in decls:
        symbol = d["symbol"]
        d["prod_refs"] = sum(c[symbol] for p, c in token_counts.items() if p.startswith("chat/src/main/"))
        d["test_refs"] = sum(c[symbol] for p, c in token_counts.items() if not p.startswith("chat/src/main/"))
        # Subtract the declaration token itself; this keeps a declaration from masquerading as a product call.
        if d["path"] in token_counts and token_counts[d["path"]][symbol]:
            d["prod_refs"] -= 1
        d["prod_writes"] = sum(c[symbol] for p, c in write_counts.items() if p.startswith("chat/src/main/"))
        d["test_writes"] = sum(c[symbol] for p, c in write_counts.items() if not p.startswith("chat/src/main/"))
        if d["kind"] == "var" and d["path"].startswith("chat/src/main/"):
            declaration_line = contents[d["path"]].splitlines()[contents[d["path"]].count("\n", 0, d["offset"])]
            if re.search(r"\bvar\s+" + re.escape(symbol) + r"\s*=", declaration_line):
                d["prod_writes"] = max(0, d["prod_writes"] - 1)
    return decls


def visible_testing_symbols(root):
    symbols = []
    decl_re = re.compile(r"\b(?:internal|public|private|protected)\s+(?:(?:const|lateinit|override|open|final|suspend|inline|operator|tailrec)\s+)*(fun|val|var|class|object|interface|typealias)\s+([A-Za-z_]\w*)")
    all_paths = []
    for prefix in ("chat/src/main/", "chat/src/test/", "chat/src/androidTest/", "chat/src/sharedAcceptance/", "chat/src/testFixtures/"):
        all_paths.extend(p for p in files_under(root, prefix) if p.endswith(".kt"))
    sources = {p: code_only(get_text(root, p)) for p in all_paths}
    for rel in files_under(root, "chat/src/main/"):
        if not rel.endswith(".kt"): continue
        raw = get_text(root, rel)
        code = code_only(raw)
        type_ranges = []
        for type_match in re.finditer(r"\b(?:class|object|interface)\s+([A-Za-z_]\w*)", code):
            brace = code.find("{", type_match.end())
            if brace < 0: continue
            depth, end = 1, brace + 1
            while end < len(code) and depth:
                if code[end] == "{": depth += 1
                elif code[end] == "}": depth -= 1
                end += 1
            if depth == 0: type_ranges.append((brace, end, type_match.group(1)))
        lines = raw.splitlines()
        for index, line in enumerate(lines):
            if "@VisibleForTesting" not in line: continue
            candidates = [line]
            for next_line in lines[index + 1:index + 4]:
                if next_line.strip(): candidates.append(next_line)
            match = next((decl_re.search(candidate) for candidate in candidates if decl_re.search(candidate)), None)
            if not match: continue
            name = match.group(2)
            line_no = index + 1 if match.string == line else index + 1 + next(j for j, candidate in enumerate(candidates[1:], 1) if match.string == candidate)
            raw_offset = sum(len(x) + 1 for x in lines[:index])
            enclosing = [entry for entry in type_ranges if entry[0] < raw_offset < entry[1]]
            owner = min(enclosing, key=lambda x: x[1] - x[0])[2] if enclosing else os.path.splitext(os.path.basename(rel))[0]
            pattern = re.compile(r"\b" + re.escape(name) + r"\b")
            member_pattern = re.compile(r"\.\s*" + re.escape(name) + r"\b")
            prod_refs, test_refs, prod_locations = 0, 0, []
            for path, text in sources.items():
                if path.startswith("chat/src/main/"):
                    candidates_prod = []
                    if path == rel:
                        lo, hi = min(enclosing, key=lambda x: x[1] - x[0])[:2] if enclosing else (0, len(text))
                        candidates_prod = [m for m in pattern.finditer(text, lo, hi)
                                           if text.count("\n", 0, m.start()) + 1 != line_no]
                    else:
                        candidates_prod = list(re.finditer(r"\b" + re.escape(owner) + r"\b[^\n;{}]{0,120}" + member_pattern.pattern, text))
                    prod_refs += len(candidates_prod)
                    if candidates_prod and len(prod_locations) < 4:
                        for m in candidates_prod[:4 - len(prod_locations)]:
                            prod_locations.append(path + ":" + str(text.count("\n", 0, m.start()) + 1))
                else:
                    test_refs += len(member_pattern.findall(text))
            symbols.append({"path": rel, "line": line_no, "owner": owner, "symbol": name, "declaration": candidates[-1].strip(),
                            "prod_refs": prod_refs, "test_refs": test_refs, "prod_locations": prod_locations})
    return symbols


def symbol_key(d):
    return d["owner"] + "." + d["symbol"]


def reflection_hits(root):
    hits = []
    apis = ("getDeclaredField", "getDeclaredMethod", "declaredMember")
    for prefix in ("chat/src/test/", "chat/src/androidTest/", "chat/src/sharedAcceptance/", "chat/src/testFixtures/"):
        for rel in files_under(root, prefix):
            if not rel.endswith(".kt"):
                continue
            raw = get_text(root, rel)
            code = code_only(raw)
            raw_lines = raw.splitlines()
            for api in apis:
                for match in re.finditer(r"\b" + api + r"\b", code):
                    line_no = code.count("\n", 0, match.start()) + 1
                    raw_line = raw_lines[line_no - 1] if line_no <= len(raw_lines) else ""
                    context = re.sub(r"\s+", " ", raw_line.strip())
                    target_match = re.search(r"\b" + api + r"\b\s*\(\s*([A-Za-z_][A-Za-z0-9_]*|\"[^\"]*\"|'[^']*')", raw_line)
                    target = target_match.group(1) if target_match else context[:180]
                    owner = os.path.splitext(os.path.basename(rel))[0]
                    ident = "r:" + sha((rel + "\0" + owner + "\0" + api + "\0" + context + "\0" + target).encode())[:16]
                    hits.append({"id": ident, "path": rel, "target_member": target, "api": api})
    return hits


def legacy_marker_hits(root, cfg):
    hits = []
    segments = {str(x).lower() for x in cfg.get("segment_words", [])}
    exact = {str(x) for group in cfg.get("exact", {}).values() for x in group}
    token_re = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
    for rel in files_under(root, "chat/src/main/"):
        if not rel.endswith((".kt", ".java", ".xml", ".json", ".txt")):
            continue
        text = get_text(root, rel)
        code = code_only(text)
        for m in token_re.finditer(code):
            token = m.group(0)
            parts = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", token)
            if token in exact or any(part.lower() in segments for part in parts):
                hits.append(("legacy_qa_marker", rel + ":" + str(text.count("\n", 0, m.start()) + 1) + ":" + token))
    return hits


def check_tree(root):
    errors, counts = [], {}
    paths = {n: os.path.join(root, "scripts", n) for n in
             ("qa-identifier-list.json", "qa-freeze-baseline.json", "public-api-allowlist.json", "qa-freeze-pins.json")}
    try:
        cfg, baseline, allowlist, pins = (read_json(paths[n]) for n in paths)
    except (OSError, ValueError) as exc:
        print("PIN_MISMATCH: required fixed gate file missing or invalid: " + str(exc))
        return 1
    actual_pins_sha = sha(open(paths["qa-freeze-pins.json"], "rb").read())
    if EXPECTED_PINS_SHA256 == "UNPINNED" or actual_pins_sha != EXPECTED_PINS_SHA256:
        print("PIN_MISMATCH: qa-freeze-pins.json sha256 does not match the checker anchor")
        return 1
    pin_pairs = [("qa-identifier-list.json", "qa_identifier_list_sha256"),
                 ("qa-freeze-baseline.json", "baseline_sha256"),
                 ("public-api-allowlist.json", "public_api_allowlist_sha256")]
    for filename, field in pin_pairs:
        got = sha(open(paths[filename], "rb").read())
        if got != pins.get(field):
            errors.append(("PIN_MISMATCH", filename))
    hits_a = comment_hits(root)
    baseline_a = {x["id"] for x in baseline.get("rule_a_comments", [])}
    new_a = [x for x in hits_a if x["id"] not in baseline_a]
    errors.extend(("t_class_comment", x["path"] + ":" + str(x["line"])) for x in new_a)
    errors.extend(legacy_marker_hits(root, cfg))
    all_decls = reference_counts(root, declarations(root, "chat/src/main/"))
    base_b = {x["id"] for x in baseline.get("rule_b_internal_symbols", [])}
    base_v = {x["id"] for x in baseline.get("rule_b_var_seams", [])}
    base_r = {x["id"] for x in baseline.get("rule_r_test_reflection", [])}
    b_hits, v_hits = [], []
    for d in all_decls:
        d["key"] = symbol_key(d)
        key = d["key"]
        if d["visibility"] == "internal" and d["test_refs"] and not d["prod_refs"]:
            ident = "b:" + sha((d["path"] + "\0" + key + "\0" + d["kind"] + "\0" + d["params"]).encode())[:16]
            b_hits.append({"id": ident, "path": d["path"], "owner": d["owner"], "symbol": d["symbol"],
                           "key": key, "kind": d["kind"], "signature_hint": d["params"]})
        if d["kind"] == "var" and d["visibility"] == "internal" and d["test_writes"] and not d["prod_writes"]:
            ident = "v:" + sha((d["path"] + "\0" + key + "\0internal_var").encode())[:16]
            v_hits.append({"id": ident, "path": d["path"], "owner": d["owner"], "symbol": d["symbol"], "kind": "internal_var"})
    errors.extend(("test_only_internal", x["key"]) for x in b_hits if x["id"] not in base_b)
    errors.extend(("test_only_var_seam", x["owner"] + "." + x["symbol"]) for x in v_hits if x["id"] not in base_v)
    # Public source symbols must have a pinned allowlist entry.
    allowed_public = {e.get("symbol_key") for e in allowlist.get("entries", [])}
    public = [d for d in all_decls if d["visibility"] == "public" and d["kind"] in ("fun", "val", "var", "class", "object", "interface", "typealias")]
    for d in public:
        if d["key"] not in allowed_public:
            errors.append(("unlisted_public_api", d["key"]))
    # BuildConfig.DEBUG and custom source sets are always forbidden.
    for rel in files_under(root, "chat/src/main/"):
        if not rel.endswith(".kt"):
            continue
        code = code_only(get_text(root, rel))
        if re.search(r"\b(?:BuildConfig\s*\.\s*DEBUG|DEBUG\s*\))", code):
            errors.append(("android_debug_branch", rel))
    src = os.path.join(root, "chat", "src")
    if os.path.isdir(src):
        for name in os.listdir(src):
            if os.path.isdir(os.path.join(src, name)) and name not in ALLOWED_SOURCESETS:
                errors.append(("android_disallowed_sourceset", name))
    gradle = os.path.join(root, "chat", "build.gradle.kts")
    if os.path.isfile(gradle):
        txt = code_only(get_text(root, "chat/build.gradle.kts"))
        for pattern in (r"\bbuildTypes\s*\{", r"\bproductFlavors\s*\{", r"\bflavorDimensions\s*\(",
                        r"\bsourceSets\s*\{[^}]*\bmain\b[^}]*\bsrcDir\s*\("):
            if re.search(pattern, txt, re.S):
                errors.append(("build_variant", "chat/build.gradle.kts:" + pattern))
    # Reflection in test sources is guarded by a pinned baseline, path + owner/member + API.
    reflection = reflection_hits(root)
    errors.extend(("test_reflection_private", x["path"] + ":" + x["api"]) for x in reflection if x["id"] not in base_r)
    counts = {"rule_a_comments": len(hits_a), "rule_b_internal_symbols": len(b_hits), "rule_b_var_seams": len(v_hits),
              "public_api_symbols": len(public), "test_reflection_private": len(reflection)}
    print("counts " + json.dumps(counts, sort_keys=True))
    for category, item in errors:
        print("HIT %s %s" % (category, item))
    print("VERDICT=" + ("PASS" if not errors else "FAIL"))
    return 0 if not errors else 1


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))), help="inspected tree root")
    args = parser.parse_args(argv)
    return check_tree(os.path.abspath(args.root))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
