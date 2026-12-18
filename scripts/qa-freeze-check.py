#!/usr/bin/env python3
"""Offline frozen-source gate. The only input is the inspected tree root."""
import argparse
import collections
import hashlib
import json
import os
import re
import sys

EXPECTED_PINS_SHA256 = "abb04d84af632bf1cc364528425513645ed895812187618141456fabf46955de"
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
APPROVAL_REQUIRED_FIELDS = frozenset({
    "approved_at", "approver", "decision_id", "proposal_ref", "proposal_sha256",
    "quote", "source_doc", "source_doc_sha256",
})
APPROVAL_SIGNATURE_KEYS = frozenset({
    "network.conet.chat.VoiceEntryPool.disqualify",
    "network.conet.chat.VoiceEntryPool.next",
    "network.conet.chat.VoiceEntryPool.record",
})


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def tokenize_comments(text):
    """Yield comments while lexing Kotlin strings and nested block comments."""
    i, n = 0, len(text)
    while i < n:
        if text.startswith('"""', i):
            end = text.find('"""', i + 3)
            i = n if end < 0 else end + 3
        elif text.startswith("//", i):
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
            j = i + 1
            while j < n:
                if text[j] == q:
                    j += 1
                    break
                if text[j] == "\\":
                    j += 2
                else:
                    j += 1
            i = j
        else:
            i += 1


def code_only(text):
    """Blank comments and Kotlin literals without changing offsets or newlines."""
    chars = list(text)
    i, n = 0, len(text)

    def blank(start, end):
        for pos in range(start, end):
            if chars[pos] != "\n":
                chars[pos] = " "

    while i < n:
        if text.startswith('"""', i):
            end = text.find('"""', i + 3)
            end = n if end < 0 else end + 3
            blank(i, end)
            i = end
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            blank(i, end)
            i = end
        elif text.startswith("/*", i):
            start, depth = i, 1
            i += 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth += 1
                    i += 2
                elif text.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            blank(start, i)
        elif text[i] in ('"', "'"):
            quote, start = text[i], i
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                elif text[i] == quote:
                    i += 1
                    break
                else:
                    i += 1
            blank(start, min(i, n))
        else:
            i += 1
    return "".join(chars)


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
        # Record types even when Kotlin omits the class body braces.
        types = []
        class_headers = []
        type_modifiers = r"(?:(?:public|internal|private|protected|open|abstract|data|sealed|enum|annotation|value|expect|actual|inner|companion|inline)\s+)*"
        type_re = re.compile(type_modifiers + r"(class|object|(?:fun\s+)?interface)\s+([A-Za-z_]\w*)")
        for m in type_re.finditer(code):
            header_end = m.end()
            paren = code.find("(", m.end())
            brace = code.find("{", m.end())
            newline = code.find("\n", m.end())
            if paren >= 0 and (brace < 0 or paren < brace) and (newline < 0 or paren < newline):
                depth, j = 1, paren + 1
                while j < len(code) and depth:
                    if code[j] == "(": depth += 1
                    elif code[j] == ")": depth -= 1
                    j += 1
                header_end = j
                # A body, when present, immediately follows the completed header (apart from whitespace).
                body = re.match(r"\s*\{", code[header_end:])
                brace = header_end + body.end() - 1 if body else -1
            elif brace >= 0 and (newline < 0 or brace < newline):
                header_end = brace
            else:
                brace = -1
                header_end = newline if newline >= 0 else len(code)
            header = code[m.start():header_end]
            line_start = code.rfind("\n", 0, m.start()) + 1
            line_prefix = code[line_start:m.start()]
            cleaned_prefix = re.sub(r"@[A-Za-z_]\w*(?:\([^)]*\))?", " ", line_prefix)
            vis_match = re.search(type_modifiers + r"$", cleaned_prefix)
            modifiers = (vis_match.group(0) if vis_match else "") + m.group(0)
            visibility = next((v for v in ("private", "internal", "protected", "public")
                               if re.search(r"\b" + v + r"\b", modifiers)), "public")
            class_headers.append((m.start(), header_end, m.group(2), header, visibility))
            if brace >= 0:
                depth, end = 1, brace + 1
                while end < len(code) and depth:
                    if code[end] == "{": depth += 1
                    elif code[end] == "}": depth -= 1
                    end += 1
            else:
                end = header_end
            if brace >= 0:
                types.append((brace, end, m.group(2), header, visibility))
        # Remove type headers to avoid treating Kotlin's `fun interface` as a function named `interface`.
        # Visibility and declaration modifiers may appear together (for example `private const val`).
        member_re = re.compile(r"(?m)^([^\n;{}]*?)\b(internal|public|private|protected)?\s*(?:const\s+)?(fun|val|var|typealias)\s+(?!interface\b)([A-Za-z_]\w*)")
        for m in member_re.finditer(code):
            start, name = m.start(), m.group(4)
            line_start = code.rfind("\n", 0, start) + 1
            prefix_text = code[line_start:m.start(4)]
            if re.search(r"\b(fun|class|object|interface)\s+\w+.*\b(fun|val|var)\s*$", prefix_text):
                continue
            enclosing = [(b, e, n, h, v) for b, e, n, h, v in types if b < start < e]
            # Declarations inside function bodies are excluded by requiring top-level or direct type-body brace depth.
            segment_start = max([b + 1 for b, e, _, _, _ in enclosing] + [0])
            segment = code[segment_start:start]
            if segment.count("{") != segment.count("}"):
                continue
            owner_names = [x[2] for x in sorted(enclosing, key=lambda x: x[0])]
            kind = m.group(3)
            vis = m.group(2) or "public"
            if m.group(2) is None:
                for hstart, hend, _, _, class_vis in class_headers:
                    if hstart <= start < hend and class_vis in ("private", "internal", "protected"):
                        vis = class_vis
                        break
            header = code[line_start:code.find("\n", m.end()) if code.find("\n", m.end()) >= 0 else len(code)]
            raw_before = text[:line_start].rstrip()
            previous_line = raw_before.splitlines()[-1] if raw_before else ""
            annotation_prefix = text[line_start:start]
            enclosing_vis = {type_vis for _, _, _, _, type_vis in enclosing}
            if "private" in enclosing_vis:
                vis = "private"
            elif vis == "public" and "internal" in enclosing_vis:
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


NATIVE_CPP_PREFIX = "chat/src/main/cpp/"
NATIVE_CPP_SUFFIXES = (".c", ".h")
WS_GUARD_PATH = "chat/src/main/assets/ChatCrypto/ws-guard.js"


def legacy_scan_target(rel):
    """Exact legacy-marker scan targets: existing extensions, own native .c/.h under cpp/, and one named JS file."""
    if rel.endswith((".kt", ".java", ".xml", ".json", ".txt")):
        return True
    if rel.startswith(NATIVE_CPP_PREFIX) and rel.endswith(NATIVE_CPP_SUFFIXES):
        return True
    return rel == WS_GUARD_PATH


def legacy_marker_hits(root, cfg):
    hits = []
    segments = {str(x).lower() for x in cfg.get("segment_words", [])}
    exact = {str(x) for group in cfg.get("exact", {}).values() for x in group}
    token_re = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
    for rel in files_under(root, "chat/src/main/"):
        if not legacy_scan_target(rel):
            continue
        text = get_text(root, rel)
        code = code_only(text)
        for m in token_re.finditer(code):
            token = m.group(0)
            parts = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", token)
            if token in exact or any(part.lower() in segments for part in parts):
                hits.append(("legacy_qa_marker", rel + ":" + str(text.count("\n", 0, m.start()) + 1) + ":" + token))
    return hits


OPUS_NATIVE_ROOT = "native/opus/"
OPUS_UPSTREAM_ROOT = "native/opus/upstream/opus-1.6.1/"
OPUS_MANIFEST_PATH = "scripts/opus-upstream-manifest.json"


def opus_native_hits(root, cfg):
    """Third-party libopus sources (r10, Peter 2026-12-16 order 01a27f69): a file under OPUS_UPSTREAM_ROOT is exempt from
    the QA identifier scan only when its sha256 equals the upstream manifest entry. Every other file under native/opus/ is
    scanned; unlisted or hash-mismatched upstream files also raise a block."""
    hits = []
    segments = {str(x).lower() for x in cfg.get("segment_words", [])}
    exact = {str(x) for group in cfg.get("exact", {}).values() for x in group}
    token_re = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
    manifest_path = os.path.join(root, OPUS_MANIFEST_PATH)
    if os.path.isfile(manifest_path):
        manifest = read_json(manifest_path)
    else:
        manifest = {}
        hits.append(("opus_manifest_missing", OPUS_MANIFEST_PATH))
    upstream_files = manifest.get("files", {})
    owned_files = manifest.get("repo_owned_files", {})
    for rel in files_under(root, OPUS_NATIVE_ROOT):
        raw = open(os.path.join(root, rel), "rb").read()
        if rel.startswith(OPUS_UPSTREAM_ROOT):
            sub = rel[len(OPUS_UPSTREAM_ROOT):]
            if sub in upstream_files:
                if upstream_files[sub] == sha(raw):
                    continue
                hits.append(("opus_upstream_hash_mismatch", rel))
            elif sub in owned_files:
                if owned_files[sub] != sha(raw):
                    hits.append(("opus_owned_hash_mismatch", rel))
            else:
                hits.append(("opus_upstream_not_in_manifest", rel))
        text = raw.decode("utf-8", "replace")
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
                 ("public-api-allowlist.json", "public_api_allowlist_sha256"),
                 # r10b (coordinator h): the upstream manifest that exempts the bundled libopus sources is pinned like the other policy files.
                 ("opus-upstream-manifest.json", "opus_upstream_manifest_sha256")]
    for filename, field in pin_pairs:
        try:
            got = sha(open(os.path.join(root, "scripts", filename), "rb").read())
        except OSError:
            got = None
        if got is None or got != pins.get(field):
            errors.append(("PIN_MISMATCH", filename))
    hits_a = comment_hits(root)
    baseline_a = {x["id"] for x in baseline.get("rule_a_comments", [])}
    new_a = [x for x in hits_a if x["id"] not in baseline_a]
    errors.extend(("t_class_comment", x["path"] + ":" + str(x["line"])) for x in new_a)
    errors.extend(legacy_marker_hits(root, cfg))
    errors.extend(opus_native_hits(root, cfg))
    for entry in allowlist.get("entries", []):
        if entry.get("status") != "approved_addition":
            continue
        key = str(entry.get("symbol_key", "<missing>"))
        approval = entry.get("approval")
        expected_fields = APPROVAL_REQUIRED_FIELDS | ({"signature"} if key in APPROVAL_SIGNATURE_KEYS else set())
        if not isinstance(approval, dict) or set(approval) != expected_fields:
            errors.append(("public_api_approval_fields", key))
            continue
        if approval.get("approver") != "project-owner":
            errors.append(("public_api_approval_approver", key))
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
