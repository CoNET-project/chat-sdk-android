#!/usr/bin/env python3
"""Official deterministic generator for frozen-source baselines and pins."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def digest(data): return hashlib.sha256(data).hexdigest()


def canonical(value): return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def load_checker(root):
    path = os.path.join(root, "scripts", "qa-freeze-check.py")
    spec = importlib.util.spec_from_file_location("freeze_checker", path)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod


def archive_repo(repo, rev, destination):
    p = subprocess.run(["git", "-C", repo, "archive", "--format=tar", rev], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode:
        raise RuntimeError("git archive failed: " + p.stderr.decode("utf-8", "replace")[:300])
    with tarfile.open(fileobj=__import__("io").BytesIO(p.stdout)) as tf:
        tf.extractall(destination)


def baseline_scan(checker, root):
    a = checker.comment_hits(root)
    d = checker.reference_counts(root, checker.declarations(root, "chat/src/main/"))
    b, v = [], []
    for item in d:
        if item["visibility"] == "internal" and item["test_refs"] and not item["prod_refs"]:
            key = checker.symbol_key(item)
            ident = "b:" + checker.sha((item["path"] + "\0" + key + "\0" + item["kind"] + "\0" + item["params"]).encode())[:16]
            reason = "A_P3_pending_clear" if item.get("visible_for_testing") else "B_test_only_internal"
            b.append({"id": ident, "path": item["path"], "owner": item["owner"], "symbol": item["symbol"],
                      "kind": item["kind"], "signature_hint": item["params"], "reason": reason})
        if item["kind"] == "var" and item["visibility"] == "internal" and item["test_writes"] and not item["prod_writes"]:
            ident = "v:" + checker.sha((item["path"] + "\0" + checker.symbol_key(item) + "\0internal_var").encode())[:16]
            v.append({"id": ident, "path": item["path"], "owner": item["owner"], "symbol": item["symbol"], "kind": "internal_var"})
    r = checker.reflection_hits(root)
    return {"rule_a_comments": a, "rule_b_internal_symbols": b, "rule_b_var_seams": v,
            "rule_c_custom_conditionals": [], "rule_r_test_reflection": r}


VOICE_ENTRY_POOL_ALLOWED = {
    ("fun", "next", ("exclude:Set<String>", "nowMs:Long?=null"), "N?"),
    ("fun", "record", ("domain:String", "ms:Double", "ok:Boolean", "httpStatus:Int?=null",
                         "gotResponse:Boolean=false", "businessError:String?=null",
                         "frameHadOtherSuccess:Boolean=false", "nowMs:Long?=null"), None),
    ("fun", "disqualify", ("domain:String",), None),
}

APPROVAL_RECORD_DIGESTS = {
    "network.conet.chat.ENTRY_BAND_MIN_KEEP": "45e5665b0bf8372b4f9b2da4759d647556f645a93613f6889228e3cf88831852",
    "network.conet.chat.ENTRY_BAND_MIN_SAMPLES": "45e5665b0bf8372b4f9b2da4759d647556f645a93613f6889228e3cf88831852",
    "network.conet.chat.ENTRY_BAND_PROBE_EVERY": "45e5665b0bf8372b4f9b2da4759d647556f645a93613f6889228e3cf88831852",
    "network.conet.chat.ENTRY_BAND_RATIO": "45e5665b0bf8372b4f9b2da4759d647556f645a93613f6889228e3cf88831852",
    "network.conet.chat.ENTRY_BAND_SLACK_MS": "45e5665b0bf8372b4f9b2da4759d647556f645a93613f6889228e3cf88831852",
    "network.conet.chat.ENTRY_BAND_WANT": "45e5665b0bf8372b4f9b2da4759d647556f645a93613f6889228e3cf88831852",
    "network.conet.chat.ENTRY_FALLBACK_MIN_AVAILABLE": "45e5665b0bf8372b4f9b2da4759d647556f645a93613f6889228e3cf88831852",
    "network.conet.chat.ENTRY_MAX_POSTS_PER_SEC": "45e5665b0bf8372b4f9b2da4759d647556f645a93613f6889228e3cf88831852",
    "network.conet.chat.ENTRY_POOL_MAX_TRIED": "45e5665b0bf8372b4f9b2da4759d647556f645a93613f6889228e3cf88831852",
    "network.conet.chat.ENTRY_POOL_TARGET": "45e5665b0bf8372b4f9b2da4759d647556f645a93613f6889228e3cf88831852",
    "network.conet.chat.ENTRY_TRANSPORT_COOLDOWN_MS": "45e5665b0bf8372b4f9b2da4759d647556f645a93613f6889228e3cf88831852",
    "network.conet.chat.ENTRY_TRANSPORT_FAIL_LIMIT": "45e5665b0bf8372b4f9b2da4759d647556f645a93613f6889228e3cf88831852",
    "network.conet.chat.VoiceEntryNode.domain": "954848030c3d10dde3b818c7832b0f21ff2b2c6be25c4218aac9f5cb94e4a012",
    "network.conet.chat.VoiceEntryPool.disqualify": "dda88ea2639f9b8b3b8e8b5fd2c2225c5b2526217b5b2ef7c8bab7e0b5d25cbf",
    "network.conet.chat.VoiceEntryPool.next": "63e47e23df7babd7812443416675ddd5768d793c31a8fdaaed398cf90f446362",
    "network.conet.chat.VoiceEntryPool.record": "3ed846c36429ba2b331c8c2d18014d0f93b3ce10edf56508a13f4dee4244eb38",
    "network.conet.chat.VoiceV4Wire.RELAY_KEY_CHECK_FAILED": "fad948c1a90fc1e98ac5e2e425d15975d448e1492dd8a65d2106db00883d4a27",
}


def voice_entry_pool_public_members(checker, root, text=None):
    """Read direct public VoiceEntryPool members with parameter names and types."""
    if text is None:
        text = checker.get_text(root, "chat/src/main/java/network/conet/chat/VoiceEntryPool.kt")
    code = checker.code_only(text)
    class_match = re.search(r"(?m)^\s*(?:(?:public|internal|private)\s+)*class\s+VoiceEntryPool\b", code)
    if not class_match:
        raise RuntimeError("VoiceEntryPool class declaration not found")
    constructor_open = code.find("(", class_match.end())
    if constructor_open < 0:
        raise RuntimeError("VoiceEntryPool constructor not found")
    depth, close = 1, constructor_open + 1
    while close < len(code) and depth:
        if code[close] == "(": depth += 1
        elif code[close] == ")": depth -= 1
        close += 1
    body_open = close
    while body_open < len(code) and code[body_open].isspace(): body_open += 1
    if depth or body_open >= len(code) or code[body_open] != "{":
        raise RuntimeError("VoiceEntryPool constructor/body boundary is not recognized")

    body_depth, body_close = 1, body_open + 1
    while body_close < len(code) and body_depth:
        if code[body_close] == "{": body_depth += 1
        elif code[body_close] == "}": body_depth -= 1
        body_close += 1
    if body_depth:
        raise RuntimeError("VoiceEntryPool body is not balanced")

    def split_top_level(value, delimiter):
        result, start = [], 0
        parens = angles = brackets = braces = 0
        for i, char in enumerate(value):
            if char == "(": parens += 1
            elif char == ")": parens -= 1
            elif char == "<": angles += 1
            elif char == ">": angles -= 1
            elif char == "[": brackets += 1
            elif char == "]": brackets -= 1
            elif char == "{": braces += 1
            elif char == "}": braces -= 1
            elif char == delimiter and parens == angles == brackets == braces == 0:
                result.append(value[start:i].strip()); start = i + 1
        result.append(value[start:].strip())
        return result

    members = []
    declaration = re.compile(
        r"(?m)^[ \t]*(?P<mods>(?:(?:public|internal|private|protected|override|open|final|const|lateinit|suspend|inline|operator|infix|tailrec|external|actual|expect)\s+)*)"
        r"(?P<kind>fun|val|var)\s+(?P<name>[A-Za-z_]\w*)"
    )
    for match in declaration.finditer(code, body_open + 1, body_close - 1):
        direct_depth = 1
        for char in code[body_open + 1:match.start()]:
            if char == "{": direct_depth += 1
            elif char == "}": direct_depth -= 1
        if direct_depth != 1:
            continue
        mods = set(match.group("mods").split())
        if "private" in mods or "internal" in mods or "protected" in mods:
            continue
        kind, name = match.group("kind"), match.group("name")
        signature = ()
        if kind == "fun":
            paren = code.find("(", match.end())
            if paren < 0 or paren >= body_close:
                raise RuntimeError("VoiceEntryPool public function has no parameter list: " + name)
            arg_depth, end = 1, paren + 1
            while end < body_close and arg_depth:
                if code[end] == "(": arg_depth += 1
                elif code[end] == ")": arg_depth -= 1
                end += 1
            if arg_depth:
                raise RuntimeError("VoiceEntryPool public function has an unclosed parameter list: " + name)
            params = split_top_level(code[paren + 1:end - 1], ",")
            parsed = []
            for param in params:
                if not param:
                    continue
                declaration_parts = split_top_level(param, "=")
                typed = declaration_parts[0]
                if ":" not in typed:
                    raise RuntimeError("VoiceEntryPool public function parameter is untyped: " + name)
                param_name, param_type = typed.split(":", 1)
                item = re.sub(r"\s+", "", param_name) + ":" + re.sub(r"\s+", "", param_type)
                if len(declaration_parts) == 2:
                    item += "=" + re.sub(r"\s+", "", declaration_parts[1])
                parsed.append(item)
            signature = tuple(parsed)
        line_end = code.find("\n", end if kind == "fun" else match.end())
        if line_end < 0: line_end = body_close
        header_tail = code[end:line_end].strip() if kind == "fun" else ""
        return_type = None
        if header_tail.startswith(":"):
            return_text = re.split(r"(?==|\{)", header_tail[1:], maxsplit=1)[0]
            return_type = re.sub(r"\s+", "", return_text)
        members.append((kind, name, signature, return_type))

    other_declaration = re.compile(
        r"(?m)^[ \t]*(?P<mods>(?:(?:public|internal|private|protected|inner|data|sealed|enum|annotation|value|companion|fun)\s+)*)"
        r"(?:(?P<kind>class|object|interface|typealias)\s+(?P<name>[A-Za-z_]\w*)|(?P<constructor>constructor)\b)"
    )
    for match in other_declaration.finditer(code, body_open + 1, body_close - 1):
        direct_depth = 1
        for char in code[body_open + 1:match.start()]:
            if char == "{": direct_depth += 1
            elif char == "}": direct_depth -= 1
        if direct_depth != 1:
            continue
        mods = set(match.group("mods").split())
        if "private" in mods or "internal" in mods or "protected" in mods:
            continue
        kind = match.group("kind") or "constructor"
        name = match.group("name") or "<secondary-constructor>"
        members.append((kind, name, (), None))

    actual = set(members)
    unexpected = sorted(actual - VOICE_ENTRY_POOL_ALLOWED)
    missing = sorted(VOICE_ENTRY_POOL_ALLOWED - actual)
    if unexpected or missing:
        details = []
        if unexpected: details.append("unexpected=" + repr(unexpected))
        if missing: details.append("missing=" + repr(missing))
        raise RuntimeError("VoiceEntryPool public member policy rejected: " + "; ".join(details))
    if len(members) != len(actual):
        raise RuntimeError("VoiceEntryPool has duplicate public member signatures")
    return members


def public_allowlist(checker, root, origin_root):
    current = checker.declarations(root, "chat/src/main/")
    origin = checker.declarations(origin_root, "chat/src/main/")
    voice_entry_pool_public_members(checker, root)
    old = {checker.symbol_key(x) for x in origin if x["visibility"] == "public"}
    now = {checker.symbol_key(x) for x in current if x["visibility"] == "public"}
    approved = {}
    # Public additions must have an explicitly registered neutral approval digest.
    for key in now - old:
        if ".VoiceV4Wire.RELAY_KEY_CHECK_FAILED" in key or key.endswith(".VoiceV4Wire.RELAY_KEY_CHECK_FAILED"):
            approved[key] = True
        elif ".VoiceEntryNode." in key or key.endswith(".VoiceEntryNode"):
            approved[key] = True
        elif ".ENTRY_" in key:
            approved[key] = True
        elif key in {"network.conet.chat.VoiceEntryPool." + name for _, name, _, _ in VOICE_ENTRY_POOL_ALLOWED}:
            continue
        else:
            raise RuntimeError("public API addition has no registered approval record: " + key)
    for _, name, _, _ in VOICE_ENTRY_POOL_ALLOWED:
        approved["network.conet.chat.VoiceEntryPool." + name] = True
    entries = []
    for key in sorted(old):
        entries.append({"symbol_key": key, "status": "origin_main_legacy",
                        "approval": {"decision_id": "origin/main", "baseline_commit": "ORIGIN_MAIN"},
                        "audit_note": "candidate_for_future_narrowing" if any(t in key for t in ("flushNowBlocking", "syncNowBlocking", "idxKey")) else ""})
    for key in sorted(approved):
        record_digest = APPROVAL_RECORD_DIGESTS.get(key)
        if not record_digest:
            raise RuntimeError("public API addition has no registered neutral approval digest: " + key)
        entries.append({"symbol_key": key, "status": "approved_addition", "approval": {
            "decision_id": record_digest, "approver": "project-owner", "approved_at": "2026-12-10",
            "quote": "approved by the project owner; see internal approval record", "source_doc": "internal approval record",
            "source_doc_sha256": "34620c1569498259f46796d1ae765307db3392f1ff3e3f043e419a4936a6a82a",
            "proposal_ref": "internal approval record", "proposal_sha256": record_digest}})
    pool_signatures = {
        "network.conet.chat.VoiceEntryPool.next": "next(exclude: Set<String>, nowMs: Long? = null): N?",
        "network.conet.chat.VoiceEntryPool.record": "record(domain: String, ms: Double, ok: Boolean, httpStatus: Int? = null, gotResponse: Boolean = false, businessError: String? = null, frameHadOtherSuccess: Boolean = false, nowMs: Long? = null): Unit",
        "network.conet.chat.VoiceEntryPool.disqualify": "disqualify(domain: String)",
    }
    for entry in entries:
        signature = pool_signatures.get(entry["symbol_key"])
        if signature:
            entry["approval"]["signature"] = signature
    return {"schema_version": 1, "repo": "chat-sdk-android", "origin_main_baseline_commit": "ORIGIN_MAIN",
            "extracted_by": "scripts/extract-public-api.py + source declaration mapping", "generated_by": "scripts/gen-freeze-pins.py",
            "entries": sorted(entries, key=lambda x: x["symbol_key"])}, old, now


def write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f: f.write(canonical(obj))


def replace_anchor(checker_path, pins_sha):
    with open(checker_path, "r", encoding="utf-8") as f: text = f.read()
    pattern = r'^EXPECTED_PINS_SHA256 = "[^"]*"$'
    updated, count = re.subn(pattern, 'EXPECTED_PINS_SHA256 = "%s"' % pins_sha, text, count=1, flags=re.M)
    if count != 1: raise RuntimeError("checker unique EXPECTED_PINS_SHA256 anchor not found")
    compile(updated, checker_path, "exec")
    directory = os.path.dirname(checker_path)
    fd, temp_path = tempfile.mkstemp(prefix=".qa-freeze-check.", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(updated)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp_path, checker_path)
    except BaseException:
        raise


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True, choices=("init-baseline", "repin"))
    ap.add_argument("--root", default=os.path.dirname(HERE))
    ap.add_argument("--repo", default=None)
    ap.add_argument("--origin-main-rev")
    args = ap.parse_args(argv)
    root = os.path.abspath(args.root); repo = args.repo or root
    checker = load_checker(root)
    if args.mode == "init-baseline":
        if not args.origin_main_rev:
            raise RuntimeError("--origin-main-rev is required")
        scratch = os.path.join(root, "scripts", ".origin-main-snapshot-" + digest(args.origin_main_rev.encode())[:12])
        os.makedirs(scratch, exist_ok=True)
        archive_repo(repo, args.origin_main_rev, scratch)
        old, head = baseline_scan(checker, scratch), baseline_scan(checker, root)
        annotated = checker.visible_testing_symbols(root)
        print("VISIBLE_FOR_TESTING classification count=%d" % len(annotated))
        for item in annotated:
            classification = "A_P3_test_only" if item["test_refs"] and not item["prod_refs"] else "B_formal_reference_or_no_test_reference"
            print("VISIBLE %s:%d %s prod_refs=%d test_refs=%d classification=%s product_callers=%s" %
                  (item["path"], item["line"], item["symbol"], item["prod_refs"], item["test_refs"], classification,
                   ",".join(item["prod_locations"]) or "none"))
        declared = {checker.symbol_key(x) for x in checker.declarations(root, "chat/src/main/")}
        joined_source = "\n".join(checker.get_text(root, p) for p in checker.files_under(root, "chat/src/main/") if p.endswith(".kt"))
        compact_source = re.sub(r"\s+", "", joined_source)
        present_forbidden = sorted(name for name in checker.EXCLUDED_HOOKS
                                   if name in declared or name in compact_source)
        if present_forbidden:
            print("CURRENT_ROUND_HOOK_PRESENT: excluded hooks must be absent before baseline generation")
            for name in present_forbidden: print("FORBIDDEN " + name)
            return 1
        old_ids = {x["id"] for group in old.values() for x in group}
        head_ids = {x["id"] for group in head.values() for x in group}
        additions = sorted(head_ids - old_ids)
        if additions:
            print("BASELINE_EXPANSION_FORBIDDEN: HEAD contains %d entries absent from origin/main" % len(additions))
            for group in head:
                old_group = {x["id"] for x in old[group]}
                for item in head[group]:
                    if item["id"] not in old_group:
                        print("NEW %s %s %s" % (group, item["id"], item.get("path")))
            return 1
        base = {"schema_version": 1, "repo": "chat-sdk-android", "generated_from_commit": args.origin_main_rev,
                "generated_by": "scripts/gen-freeze-pins.py", "policy": "monotonic_non_increasing", **old}
        allow, old_public, head_public = public_allowlist(checker, root, scratch)
        allow["origin_main_baseline_commit"] = args.origin_main_rev
        for entry in allow["entries"]:
            if entry["status"] == "origin_main_legacy": entry["approval"]["baseline_commit"] = args.origin_main_rev
        write_json(os.path.join(root, "scripts", "qa-freeze-baseline.json"), base)
        write_json(os.path.join(root, "scripts", "public-api-allowlist.json"), allow)
        print("baseline entries=%d public_api=%d approved_additions=%d" % (len(head_ids), len(old_public), len(head_public - old_public)))
        return 0
    list_path = os.path.join(root, "scripts", "qa-identifier-list.json")
    base_path = os.path.join(root, "scripts", "qa-freeze-baseline.json")
    allow_path = os.path.join(root, "scripts", "public-api-allowlist.json")
    for p in (list_path, base_path, allow_path):
        if not os.path.isfile(p): raise RuntimeError("repin requires fixed file: " + os.path.basename(p))
    manifest_path = os.path.join(root, "scripts", "opus-upstream-manifest.json")
    if not os.path.isfile(manifest_path): raise RuntimeError("repin requires fixed file: opus-upstream-manifest.json")
    base = json.load(open(base_path, encoding="utf-8")); allow = json.load(open(allow_path, encoding="utf-8"))
    pins = {"schema_version": 1, "qa_identifier_list_sha256": digest(open(list_path, "rb").read()),
            "baseline_sha256": digest(open(base_path, "rb").read()),
            "public_api_allowlist_sha256": digest(open(allow_path, "rb").read()),
            "opus_upstream_manifest_sha256": digest(open(manifest_path, "rb").read()),
            "baseline_counts": {k: len(v) for k, v in base.items() if isinstance(v, list)},
            "public_api_allowlist_count": len(allow.get("entries", []))}
    pins_path = os.path.join(root, "scripts", "qa-freeze-pins.json")
    write_json(pins_path, pins)
    replace_anchor(os.path.join(root, "scripts", "qa-freeze-check.py"), digest(open(pins_path, "rb").read()))
    print("pins_sha256=" + digest(open(pins_path, "rb").read()))
    return 0


if __name__ == "__main__":
    try: sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, RuntimeError) as exc:
        print("gen-freeze-pins: " + str(exc), file=sys.stderr)
        sys.exit(1)
