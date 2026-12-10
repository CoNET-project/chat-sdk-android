#!/usr/bin/env python3
"""Frozen-source QA gate for chat-sdk-android (strip-qa-sdk-android-20261205).

It checks a frozen commit (default HEAD) before a formal build, a freeze or a merge to main.
The object checked is the source of that commit, read with `git archive` (never the working tree and never a built
artifact). Built artifacts are not evidence of QA removal.

What is checked
  formal_source      chat/src/main/** (the formal AAR's compiled sources and assets). Code and string tokens, comments
                     excluded. Any QA token is a blocking hit.
  formal_build_chain build files and scripts that produce the formal AAR. Only the lines that carry a QA token are
                     looked at, and each must be in the list's build_manifest (fail closed on any new QA line).
  report_only        tests, QA source sets, spec, docs, maven, other scripts: counted and printed, never blocking.
  advisory           QA words in comments of the formal source: printed, never blocking.

Exit codes: 0 gate passes (blocking hits 0 and manifest violations 0); 1 gate fails; 2 misuse.

Modes
  qa_freeze_check.py [--rev REV] [--list FILE] [--json OUT]        gate on a commit
  qa_freeze_check.py --dir DIR ...                                  gate on an exported directory (negative controls)
  qa_freeze_check.py --print-build-hits [--rev REV]                 print build-chain QA lines (to derive the manifest)
  qa_freeze_check.py --selftest                                     run the negative controls and report
  qa_freeze_check.py --buildconfig FILE                             also compare a generated formal BuildConfig.java

The script prints only counts, file paths, line numbers and the matched token names. It never prints secrets.
Python 3.9 compatible, standard library only.
"""
import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LIST = os.path.join(HERE, "qa-identifier-list.json")
TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
SEG_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
SUB_RE = re.compile(r"[A-Za-z]+|[0-9]+")
TEXT_SUFFIXES_CODE = (".kt", ".kts", ".java", ".gradle", ".js", ".mjs", ".ts", ".sh", ".py", ".pro", ".toml", ".properties", ".json", ".md", ".txt", ".yml", ".yaml", ".xml", ".html", ".css", ".swift", ".mk", ".cfg", ".tsv")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def load_list(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def segments(token):
    """Split an identifier-like token into camel, underscore, dot, slash and digit segments."""
    out = []
    for part in token.split("_"):
        for sub in SUB_RE.findall(part):
            out.extend(SEG_RE.findall(sub))
    return out


def is_qa_token(token, seg_words):
    for seg in segments(token):
        if seg.lower() in seg_words:
            return True
    return False


def tokenize(text, style):
    # Returns a list of (kind, value, start_offset) with kind in {code, str, cmt}; start_offset indexes into text.
    # style 'kt': // and nested block comments, double-quoted, single-quoted and triple-quoted strings.
    # style 'js': // and block comments, double, single and backtick strings (minified files use style 'plain').
    # style 'sh': # comments. style 'plain': the whole text is code, no comment stripping.
    out = []
    n = len(text)
    i = 0
    code_start = None  # absolute offset where the current code chunk starts

    def flush_code(end):
        nonlocal code_start
        if code_start is not None and end > code_start:
            out.append(("code", text[code_start:end], code_start))
        code_start = None

    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if style == "sh" and c == "#":
            flush_code(i)
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(("cmt", text[i:j], i))
            i = j
            continue
        if style in ("kt", "js"):
            if c == "/" and nxt == "/":
                flush_code(i)
                j = text.find("\n", i)
                j = n if j < 0 else j
                out.append(("cmt", text[i:j], i))
                i = j
                continue
            if c == "/" and nxt == "*":
                flush_code(i)
                depth = 0
                j = i
                while j < n:
                    if text.startswith("/*", j):
                        depth += 1
                        j += 2
                    elif text.startswith("*/", j):
                        depth -= 1
                        j += 2
                        if depth == 0:
                            break
                    else:
                        j += 1
                out.append(("cmt", text[i:j], i))
                i = j
                continue
        is_quote = c == '"' or (c == "'" and style in ("kt", "sh")) or (c == "`" and style == "js")
        if is_quote:
            flush_code(i)
            if style == "kt" and c == '"' and text.startswith('"""', i):
                close = text.find('"""', i + 3)
                close = n if close < 0 else close
                out.append(("str", text[i + 3:close], i + 3))
                i = min(n, close + 3)
                continue
            j = i + 1
            while j < n:
                cj = text[j]
                if cj == "\\":
                    j += 2
                    continue
                if cj == c:
                    break
                if cj == "\n" and style != "js":
                    break
                j += 1
            out.append(("str", text[i + 1:j], i + 1))
            i = j + 1
            continue
        if code_start is None:
            code_start = i
        i += 1
    flush_code(n)
    return out


def style_for(relpath, minified=False):
    base = os.path.basename(relpath)
    if relpath.endswith(".sh") or relpath.endswith(".py"):
        return "sh"
    if relpath.endswith(".kt") or relpath.endswith(".kts") or relpath.endswith(".java") or relpath.endswith(".gradle"):
        return "kt"
    if relpath.endswith((".js", ".mjs", ".ts")):
        return "plain" if minified else "js"
    if base.endswith(".pro") or base.endswith(".toml") or base.endswith(".properties") or relpath.endswith(".md") or relpath.endswith(".json") or relpath.endswith(".txt"):
        return "plain"
    return "plain"


def scan_tokens(text, relpath, cfg, minified=False):
    """Return hit dicts for one file: category, token, line (1-based), where (code|str|cmt)."""
    seg_words = set(w.lower() for w in cfg["segment_words"])
    t_suffixes = tuple(cfg.get("t_class_suffixes", []))
    exact = {}
    for cat, names in cfg["exact"].items():
        for nm in names:
            exact[nm] = cat
    style = style_for(relpath, minified)
    newlines = [m.start() for m in re.finditer("\n", text)]
    import bisect
    hits = []
    for kind, seg, off in tokenize(text, style):
        where = {"cmt": "cmt", "str": "str"}.get(kind, "code")
        for m in TOKEN_RE.finditer(seg):
            tok = m.group(0)
            ln = bisect.bisect_left(newlines, off + m.start()) + 1
            if tok in exact:
                hits.append({"category": exact[tok], "token": tok, "line": ln, "where": where})
            if is_qa_token(tok, seg_words):
                hits.append({"category": "qa_segment", "token": tok, "line": ln, "where": where})
            if t_suffixes and tok.endswith(t_suffixes):
                hits.append({"category": "t_class_for_tests", "token": tok, "line": ln, "where": where})
    return hits


def read_scope_files(root, prefixes=None, files=None):
    """Walk root and return relative paths under prefixes (or exact files)."""
    result = []
    if files is not None:
        for f in files:
            p = os.path.join(root, f)
            if os.path.isfile(p):
                result.append(f)
        return sorted(result)
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d != ".git"]
        for name in fn:
            full = os.path.join(dp, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if any(rel.startswith(p) for p in prefixes):
                result.append(rel)
    return sorted(result)


def is_binary(path):
    with open(path, "rb") as f:
        head = f.read(4096)
    return b"\x00" in head


def exempt_set(cfg):
    return set(e["path"] for e in cfg.get("exempt_paths", []))


def vendor_pin_for(rel, sha, cfg):
    for pin in cfg.get("vendor_pins", []):
        if pin["path"] == rel and pin["sha256"] == sha:
            return pin
    return None


def check_buildconfig(path, expect, absent=()):
    """Compare the generated formal BuildConfig fields with the list's formal_buildconfig_expect, and require that every name in
    formal_buildconfig_absent is not generated at all (a removed QA switch must not come back as a field). Returns (ok, detail list)."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()
    found = {}
    for m in re.finditer(r"public static final (?:boolean|String) (\w+) = (true|false|\"[^\"]*\");", text):
        val = m.group(2).strip('"')
        found[m.group(1)] = val
    detail = []
    ok = True
    for name, want in expect.items():
        got = found.get(name)
        status = "ok" if got == want else "MISMATCH"
        if got != want:
            ok = False
        detail.append({"field": name, "expected": want, "got": got, "status": status})
    for name in absent:
        got = found.get(name)
        status = "ok" if got is None else "PRESENT"
        if got is not None:
            ok = False
        detail.append({"field": name, "expected": "absent", "got": got, "status": status})
    return ok, detail


def export_rev(repo, rev, dest):
    """Export the commit with git archive (the frozen source), into dest."""
    proc = subprocess.run(["git", "-C", repo, "archive", "--format=tar", rev], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        raise SystemExit("git archive failed: " + proc.stderr.decode("utf-8", "replace")[:300])
    with tarfile.open(fileobj=io.BytesIO(proc.stdout)) as tf:
        tf.extractall(dest)


def rev_info(repo, rev):
    commit = subprocess.run(["git", "-C", repo, "rev-parse", rev], stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()
    tree = subprocess.run(["git", "-C", repo, "rev-parse", rev + "^{tree}"], stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()
    return commit, tree


def run_gate(root, cfg, prefixes=None, label="gate"):
    """Scan the formal source and the formal build chain under root. Returns a result dict."""
    res = {
        "label": label,
        "formal_source": {"files": 0, "blocking": [], "advisory": [], "by_category": {}, "by_file": {}},
        "formal_build_chain": {"files": 0, "qa_lines": [], "violations": [], "known_allowed": 0, "manifest_missing": []},
        "report_only": {},
    }
    src_prefixes = prefixes if prefixes else cfg["formal_source_prefixes"]
    src_files = read_scope_files(root, prefixes=src_prefixes)
    exempt = exempt_set(cfg)
    res["exempt_seen"] = sorted(f for f in src_files if f in exempt)
    res["vendor_known"] = []
    for rel in src_files:
        full = os.path.join(root, rel)
        if rel in exempt or is_binary(full):
            continue
        res["formal_source"]["files"] += 1
        pin = vendor_pin_for(rel, sha256_file(full), cfg)
        if pin is not None:
            with open(full, "r", encoding="utf-8", errors="replace") as f:
                vtext = f.read()
            vhits = scan_tokens(vtext, rel, cfg, minified=True)
            vcode = [h for h in vhits if h["where"] != "cmt"]
            if len(vcode) == pin["expected_token_hits"]:
                res["vendor_known"].append({"file": rel, "sha256": pin["sha256"], "token_hits": len(vcode), "status": "pinned third-party, known token hits"})
                continue
            for h in vcode:
                h["file"] = rel
                h["category"] = "vendor_count_mismatch"
                res["formal_source"]["blocking"].append(h)
            continue
        # QA path segments
        for seg in rel.split("/"):
            base = seg.split(".")[0]
            if is_qa_token(base, set(w.lower() for w in cfg["segment_words"])):
                res["formal_source"]["blocking"].append({"category": "qa_path", "token": base, "file": rel, "line": 0, "where": "path"})
        with open(full, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
        minified = ".min." in rel
        for h in scan_tokens(text, rel, cfg, minified=minified):
            h["file"] = rel
            if h["where"] == "cmt":
                res["formal_source"]["advisory"].append(h)
            else:
                res["formal_source"]["blocking"].append(h)
    for h in res["formal_source"]["blocking"]:
        res["formal_source"]["by_category"][h["category"]] = res["formal_source"]["by_category"].get(h["category"], 0) + 1
        res["formal_source"]["by_file"][h["file"]] = res["formal_source"]["by_file"].get(h["file"], 0) + 1

    # formal build chain: manifest mode
    manifest = cfg.get("build_manifest", {})
    seen_manifest_lines = set()
    for rel in cfg["formal_build_chain_files"]:
        full = os.path.join(root, rel)
        if not os.path.isfile(full):
            continue
        res["formal_build_chain"]["files"] += 1
        with open(full, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().split("\n")
        allowed = set(manifest.get(rel, []))
        for idx, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            # tokens of this single line without its comment part
            per_line = scan_tokens(raw, rel, cfg)
            code_hits = [h for h in per_line if h["where"] != "cmt"]
            if not code_hits:
                continue
            if stripped in allowed:
                res["formal_build_chain"]["known_allowed"] += 1
                seen_manifest_lines.add((rel, stripped))
                res["formal_build_chain"]["qa_lines"].append({"file": rel, "line": idx, "status": "known", "tokens": sorted(set(h["token"] for h in code_hits))})
            else:
                res["formal_build_chain"]["violations"].append({"file": rel, "line": idx, "tokens": sorted(set(h["token"] for h in code_hits)), "text_sha256": hashlib.sha256(stripped.encode("utf-8")).hexdigest()[:16]})
                res["formal_build_chain"]["qa_lines"].append({"file": rel, "line": idx, "status": "VIOLATION", "tokens": sorted(set(h["token"] for h in code_hits))})
    for rel, lines_ in manifest.items():
        for ln in lines_:
            if (rel, ln) not in seen_manifest_lines:
                res["formal_build_chain"]["manifest_missing"].append({"file": rel, "text_prefix": ln[:60]})

    # formal BuildConfig evidence (generated before packaging; the formal values must match the list)
    res["formal_buildconfig"] = None
    if cfg.get("_buildconfig"):
        ok_bc, detail = check_buildconfig(cfg["_buildconfig"], cfg.get("formal_buildconfig_expect", {}), cfg.get("formal_buildconfig_absent", []))
        res["formal_buildconfig"] = {"ok": ok_bc, "detail": detail, "file_sha256": sha256_file(cfg["_buildconfig"])}

    # report-only scopes
    for name, prefs in cfg.get("report_only_prefixes", {}).items():
        files = read_scope_files(root, prefixes=prefs)
        counts = {"files": 0, "code_or_str_hits": 0, "cmt_hits": 0, "binary_skipped": 0, "exempt_skipped": 0}
        for rel in files:
            full = os.path.join(root, rel)
            if rel in exempt:
                counts["exempt_skipped"] += 1
                continue
            if is_binary(full):
                counts["binary_skipped"] += 1
                continue
            counts["files"] += 1
            with open(full, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
            for h in scan_tokens(text, rel, cfg):
                if h["where"] == "cmt":
                    counts["cmt_hits"] += 1
                else:
                    counts["code_or_str_hits"] += 1
        res["report_only"][name] = counts
    return res


def gate_verdict(res):
    blocking = len(res["formal_source"]["blocking"])
    viol = len(res["formal_build_chain"]["violations"])
    bc = res.get("formal_buildconfig")
    if bc is not None and not bc["ok"]:
        viol += sum(1 for d in bc["detail"] if d["status"] != "ok")
    ok = blocking == 0 and viol == 0
    return ok, blocking, viol


def print_result(res, out):
    fs = res["formal_source"]
    fb = res["formal_build_chain"]
    ok, blocking, viol = gate_verdict(res)
    out.write("[%s] formal_source files=%d blocking_hits=%d advisory_comment_hits=%d\n" % (res["label"], fs["files"], blocking, len(fs["advisory"])))
    for cat in sorted(fs["by_category"]):
        out.write("  category %-17s %d\n" % (cat, fs["by_category"][cat]))
    for fn in sorted(fs["by_file"], key=lambda k: -fs["by_file"][k])[:60]:
        out.write("  file %-88s %d\n" % (fn, fs["by_file"][fn]))
    for vk in res.get("vendor_known", []):
        out.write("[%s] vendor_known %s token_hits=%d sha256=%s\n" % (res["label"], vk["file"], vk["token_hits"], vk["sha256"][:16]))
    if res.get("exempt_seen"):
        out.write("[%s] exempt (not scanned): %s\n" % (res["label"], ", ".join(res["exempt_seen"])))
    out.write("[%s] formal_build_chain files=%d known_qa_lines=%d violations=%d manifest_missing=%d\n" % (res["label"], fb["files"], fb["known_allowed"], viol, len(fb["manifest_missing"])))
    for v in fb["violations"]:
        out.write("  VIOLATION %s:%d tokens=%s text_sha256_16=%s\n" % (v["file"], v["line"], ",".join(v["tokens"]), v["text_sha256"]))
    if res.get("formal_buildconfig"):
        bc = res["formal_buildconfig"]
        out.write("[%s] formal_buildconfig %s file_sha256=%s\n" % (res["label"], "ok" if bc["ok"] else "MISMATCH", bc["file_sha256"][:16]))
        for d in bc["detail"]:
            out.write("  %-28s expected=%-8s got=%-8s %s\n" % (d["field"], d["expected"], d["got"], d["status"]))
    for name, c in sorted(res["report_only"].items()):
        out.write("[%s] report_only %-24s files=%d code_or_str_hits=%d cmt_hits=%d binary_skipped=%d exempt_skipped=%d\n" % (res["label"], name, c["files"], c["code_or_str_hits"], c["cmt_hits"], c["binary_skipped"], c["exempt_skipped"]))
    out.write("RESULT %s: %s (blocking=%d, build_violations=%d)\n" % (res["label"], "PASS" if ok else "FAIL", blocking, viol))


def cmd_print_build_hits(root, cfg, out):
    for rel in cfg["formal_build_chain_files"]:
        full = os.path.join(root, rel)
        if not os.path.isfile(full):
            continue
        with open(full, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().split("\n")
        for idx, raw in enumerate(lines, start=1):
            hits = [h for h in scan_tokens(raw, rel, cfg) if h["where"] != "cmt"]
            if hits:
                out.write("%s:%d\t%s\n" % (rel, idx, raw.strip()))


def make_fixture(dest, main_extra=None, build_extra=None, comment_only=None):
    """Synthetic clean tree used by the negative controls (not the product tree)."""
    os.makedirs(os.path.join(dest, "chat/src/main/java/network/conet/chat"), exist_ok=True)
    with open(os.path.join(dest, "chat/src/main/java/network/conet/chat/Clean.kt"), "w", encoding="utf-8") as f:
        f.write("package network.conet.chat\n\n// product comment only\nobject Clean {\n    val seqAtStart = 1\n    fun parkNotReady() = \"Iraq\"\n    val Qatar = 2\n}\n")
    with open(os.path.join(dest, "chat/build.gradle.kts"), "w", encoding="utf-8") as f:
        f.write("plugins {\n    alias(libs.plugins.android.library)\n}\n")
    for rel in ["build.gradle.kts", "settings.gradle.kts", "gradle.properties", "gradle/libs.versions.toml", "gradle/wrapper/gradle-wrapper.properties", "chat/consumer-rules.pro", "scripts/publish-maven.sh"]:
        p = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if not os.path.exists(p):
            with open(p, "w", encoding="utf-8") as f:
                f.write("# neutral\n")
    if main_extra:
        p = os.path.join(dest, "chat/src/main/java/network/conet/chat/Extra.kt")
        with open(p, "w", encoding="utf-8") as f:
            f.write(main_extra)
    if build_extra:
        with open(os.path.join(dest, "chat/build.gradle.kts"), "a", encoding="utf-8") as f:
            f.write(build_extra)
    if comment_only:
        p = os.path.join(dest, "chat/src/main/java/network/conet/chat/Commented.kt")
        with open(p, "w", encoding="utf-8") as f:
            f.write("package network.conet.chat\n" + comment_only)


def selftest(repo, cfg, list_path, out):
    results = []

    def check(name, expect_fail, root, prefixes=None):
        res = run_gate(root, cfg, prefixes=prefixes, label=name)
        ok, blocking, viol = gate_verdict(res)
        failed = not ok
        passed = failed if expect_fail else (not failed)
        results.append((name, "expect FAIL" if expect_fail else "expect PASS", "got FAIL" if failed else "got PASS", blocking, viol, passed))
        return res

    tmp = tempfile.mkdtemp(prefix="qa-selftest-")
    try:
        # N0 clean synthetic fixture must pass (no false positives from seqAtStart, parkNotReady, Iraq, Qatar)
        fx0 = os.path.join(tmp, "fx0")
        make_fixture(fx0)
        check("N0 clean synthetic fixture", False, fx0)
        # N1 planted QA segment identifier in formal source
        fx1 = os.path.join(tmp, "fx1")
        make_fixture(fx1, main_extra="package network.conet.chat\nobject Extra { val qaSendId = 1 }\n")
        check("N1 planted qaSendId in formal source", True, fx1)
        # N2 planted exact switch name in formal source
        fx2 = os.path.join(tmp, "fx2")
        make_fixture(fx2, main_extra="package network.conet.chat\nobject Extra { val w = HISTORY_WRITES }\n")
        check("N2 planted HISTORY_WRITES in formal source", True, fx2)
        # N3 QA word only in a comment: advisory, gate passes
        fx3 = os.path.join(tmp, "fx3")
        make_fixture(fx3, comment_only="// a QA note only\n/* qa comment */\n")
        check("N3 QA word only in a comment (advisory)", False, fx3)
        # N4 unguarded QA source set added to the build chain: manifest violation
        fx4 = os.path.join(tmp, "fx4")
        make_fixture(fx4, build_extra='\nandroid { sourceSets { getByName("main").kotlin.srcDir("src/qa/java") } }\n')
        check("N4 unguarded src/qa/java in build chain", True, fx4)
        # N5 QA path string in formal source
        fx5 = os.path.join(tmp, "fx5")
        make_fixture(fx5, main_extra='package network.conet.chat\nval p = "src/qaTest/java"\n')
        check("N5 src/qaTest/java string in formal source", True, fx5)
        # N6 QA file name in formal source
        fx6 = os.path.join(tmp, "fx6")
        make_fixture(fx6)
        os.makedirs(os.path.join(fx6, "chat/src/main/java/network/conet/chat"), exist_ok=True)
        with open(os.path.join(fx6, "chat/src/main/java/network/conet/chat/QaWebEmit.kt"), "w", encoding="utf-8") as f:
            f.write("package network.conet.chat\nobject Nothing\n")
        check("N6 QA-named file in formal source", True, fx6)
        # N11 a build variant block in the formal build chain: manifest violation
        fx11 = os.path.join(tmp, "fx11")
        make_fixture(fx11, build_extra='\nandroid { buildTypes { create("qa") { } } }\n')
        check("N11 build variant (buildTypes qa) in build chain", True, fx11)
        # N12 T class (J147 item 1, iOS parity): a *ForTest(s) identifier in formal source must FAIL (B15)
        fx12 = os.path.join(tmp, "fx12")
        make_fixture(fx12, main_extra="package network.conet.chat\nobject Extra { fun resetForTests() {} }\n")
        check("N12 planted resetForTests in formal source (T class)", True, fx12)
        # N12b a *ForTests name inside a string of formal source must FAIL
        fx12b = os.path.join(tmp, "fx12b")
        make_fixture(fx12b, main_extra='package network.conet.chat\nval n = "restartForTests"\n')
        check("N12b planted restartForTests string in formal source", True, fx12b)
        # N12c the VisibleForTesting annotation is not a T-class token: must PASS
        fx12c = os.path.join(tmp, "fx12c")
        make_fixture(fx12c, main_extra="package network.conet.chat\nimport androidx.annotation.VisibleForTesting\nobject Extra { @VisibleForTesting internal val seam = 1 }\n")
        check("N12c @VisibleForTesting seam is not a T-class token", False, fx12c)
        # N12d a *ForTest name only in a comment: advisory, must PASS
        fx12d = os.path.join(tmp, "fx12d")
        make_fixture(fx12d, comment_only="// resetForTests was removed from main\n")
        check("N12d T-class name only in a comment (advisory)", False, fx12d)
        # N9 BuildConfig with a QA switch on: must FAIL; N9b the switch field present with its false value: must FAIL (the name must be
        # absent); N10 formal values (no QA field generated): must PASS
        bc_ok = os.path.join(tmp, "BuildConfig.ok.java")
        bc_bad = os.path.join(tmp, "BuildConfig.bad.java")
        bc_false = os.path.join(tmp, "BuildConfig.false.java")
        base_bc = ("package network.conet.chat;\npublic final class BuildConfig {\n"
                   "  public static final boolean ACCOUNT_CREATE_REGISTER = true;\n"
                   "  public static final boolean HISTORY_WRITES = true;\n"
                   "  public static final String VERSION_NAME = \"0.2.42\";\n%s}\n")
        with open(bc_ok, "w", encoding="utf-8") as f:
            f.write(base_bc % "")
        with open(bc_bad, "w", encoding="utf-8") as f:
            f.write(base_bc % "  public static final boolean WALLET_CREDENTIAL_QA = true;\n")
        with open(bc_false, "w", encoding="utf-8") as f:
            f.write(base_bc % "  public static final boolean WALLET_CREDENTIAL_QA = false;\n")
        fx_bc = os.path.join(tmp, "fxbc")
        make_fixture(fx_bc)
        saved = cfg.get("_buildconfig")
        cfg["_buildconfig"] = bc_ok
        check("N10 formal BuildConfig values (no QA field generated)", False, fx_bc)
        cfg["_buildconfig"] = bc_bad
        check("N9 BuildConfig with WALLET_CREDENTIAL_QA=true", True, fx_bc)
        cfg["_buildconfig"] = bc_false
        check("N9b BuildConfig with WALLET_CREDENTIAL_QA present (false)", True, fx_bc)
        cfg["_buildconfig"] = saved
        # N7 the whole ee6f929 QA switches: base commit with QA must fail (ancestor control, run on a real commit)
        if repo:
            anc = os.path.join(tmp, "anc")
            os.makedirs(anc)
            export_rev(repo, cfg["_ancestor_rev"], anc)
            check("N7 ancestor commit %s with QA code" % cfg["_ancestor_rev"][:7], True, anc)
            # N8 positive control: QA source sets must be seen by the scanner (not in the formal gate)
            pos = run_gate(anc, cfg, prefixes=["chat/src/qa/", "chat/src/qaTest/"], label="N8 positive QA source sets")
            n_pos = len(pos["formal_source"]["blocking"])
            results.append(("N8 positive control: QA source sets carry hits", "expect >0", "got %d" % n_pos, n_pos, 0, n_pos > 0))
        # N13-N19 (sdk-android S4, 2026-12-08): each test-seam token added to exact.test_seam must FAIL when planted in formal source
        fx13 = os.path.join(tmp, "fx13")
        make_fixture(fx13, main_extra="package network.conet.chat\nobject Extra { val crashAt: String? = null }\n")
        check("N13 planted crashAt in formal source", True, fx13)
        fx14 = os.path.join(tmp, "fx14")
        make_fixture(fx14, main_extra="package network.conet.chat\nobject Extra { val writeRevert = true }\n")
        check("N14 planted writeRevert in formal source", True, fx14)
        fx15 = os.path.join(tmp, "fx15")
        make_fixture(fx15, main_extra="package network.conet.chat\nobject Extra { class Counters }\n")
        check("N15 planted Counters class in formal source", True, fx15)
        fx16 = os.path.join(tmp, "fx16")
        make_fixture(fx16, main_extra="package network.conet.chat\nobject Extra { val counters = 1 }\n")
        check("N16 planted counters in formal source", True, fx16)
        fx17 = os.path.join(tmp, "fx17")
        make_fixture(fx17, main_extra="package network.conet.chat\nobject Extra { val crashAfterWrite = true }\n")
        check("N17 planted crashAfterWrite in formal source", True, fx17)
        fx18 = os.path.join(tmp, "fx18")
        make_fixture(fx18, main_extra="package network.conet.chat\nobject Extra { val crashAfter = true }\n")
        check("N18 planted crashAfter in formal source", True, fx18)
        fx19 = os.path.join(tmp, "fx19")
        make_fixture(fx19, main_extra="package network.conet.chat\nobject Extra { fun externalWrite() {} }\n")
        check("N19 planted externalWrite in formal source", True, fx19)
        # N20 the same seam tokens in a test source set are report-only: must PASS
        fx20 = os.path.join(tmp, "fx20")
        make_fixture(fx20)
        os.makedirs(os.path.join(fx20, "chat/src/sharedAcceptance/java/network/conet/chat/nativekey"), exist_ok=True)
        with open(os.path.join(fx20, "chat/src/sharedAcceptance/java/network/conet/chat/nativekey/SeamSpec.kt"), "w", encoding="utf-8") as f:
            f.write("package network.conet.chat.nativekey\nobject SeamSpec { val crashAt: String? = null; val counters = 1 }\n")
        check("N20 seam tokens in sharedAcceptance (report only)", False, fx20)
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    all_ok = True
    out.write("selftest (list %s)\n" % os.path.basename(list_path))
    for name, exp, got, blocking, viol, passed in results:
        all_ok = all_ok and passed
        out.write("  %-58s %-14s %-12s blocking=%-5s build_violations=%-3s %s\n" % (name, exp, got, blocking, viol, "OK" if passed else "MISMATCH"))
    out.write("SELFTEST %s\n" % ("PASS" if all_ok else "FAIL"))
    return all_ok


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rev", default="HEAD", help="commit to check (default HEAD)")
    ap.add_argument("--repo", default=None, help="git repository (default: this script's repo)")
    ap.add_argument("--dir", default=None, help="check an exported directory instead of a commit")
    ap.add_argument("--list", default=DEFAULT_LIST, help="identifier list json")
    ap.add_argument("--json", default=None, help="write the full result as json to this file")
    ap.add_argument("--print-build-hits", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--ancestor-rev", default=None, help="for --selftest: an older commit that carries QA code")
    ap.add_argument("--buildconfig", default=None, help="generated BuildConfig.java of the formal build (config evidence)")
    args = ap.parse_args(argv)
    cfg = load_list(args.list)
    repo = args.repo or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = sys.stdout
    out.write("checker sha256 %s\n" % sha256_file(os.path.abspath(__file__)))
    out.write("list sha256 %s (%s)\n" % (sha256_file(args.list), cfg.get("list_version", "")))

    if args.selftest:
        cfg["_ancestor_rev"] = args.ancestor_rev or "6b48bb056753999eb1a3aee9a8838a5de690ac64"
        ok = selftest(repo, cfg, args.list, out)
        return 0 if ok else 1

    tmp = None
    try:
        if args.dir:
            root = os.path.abspath(args.dir)
            label = "dir"
        else:
            commit, tree = rev_info(repo, args.rev)
            if not commit:
                sys.stderr.write("cannot resolve rev %s\n" % args.rev)
                return 2
            tmp = tempfile.mkdtemp(prefix="qa-freeze-")
            export_rev(repo, commit, tmp)
            root = tmp
            label = commit[:12]
            out.write("rev %s commit %s tree %s\n" % (args.rev, commit, tree))
        if args.print_build_hits:
            cmd_print_build_hits(root, cfg, out)
            return 0
        cfg["_buildconfig"] = args.buildconfig
        res = run_gate(root, cfg, label=label)
        print_result(res, out)
        if args.json:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(res, f, ensure_ascii=False, indent=1, sort_keys=True)
        ok, _, _ = gate_verdict(res)
        return 0 if ok else 1
    finally:
        if tmp:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
