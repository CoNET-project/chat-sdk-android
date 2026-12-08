#!/usr/bin/env python3
"""Blocking check of released artifacts: no testFixtures variant and no testFixtures product.

Usage: python3 -I scripts/check-release-no-testfixtures.py <file-or-dir> [<file-or-dir> ...]

Every file given, and every file under a directory given, is scanned. A hit is any of:
  - a file name that carries testFixtures or test-fixtures (for example a -test-fixtures.jar classifier);
  - a zip entry name, or the bytes of a zip entry, of an AAR or JAR (nested JARs included) carrying the same words;
  - bytes of a plain file (POM, Gradle module metadata, other text) that name a testFixtures variant
    (testFixturesApiElements, testFixturesRuntimeElements) or a test-fixtures artifact.

Exit 0: at least one file scanned and no hit.
Exit 1: a hit, or nothing scanned.
Exit 2: misuse (no path given, or a path that does not exist).

Standard library only. publish-maven.sh runs it on the release build outputs before it publishes, and on the published directory after.
"""
import io
import os
import re
import sys
import zipfile

PATTERN = re.compile(rb"test-?fixtures", re.IGNORECASE)
MAX_NESTED = 3


def scan_zip(data, label, hits, depth):
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist():
            name = info.filename
            if PATTERN.search(name.encode("utf-8", "replace")):
                hits.append("%s: zip entry name %s" % (label, name))
            payload = zf.read(info)
            if depth < MAX_NESTED and zipfile.is_zipfile(io.BytesIO(payload)):
                scan_zip(payload, label + "!" + name, hits, depth + 1)
            elif PATTERN.search(payload):
                hits.append("%s: zip entry content %s" % (label, name))


def scan_file(path, hits, scanned):
    scanned.append(path)
    if PATTERN.search(os.path.basename(path).encode("utf-8", "replace")):
        hits.append("%s: file name" % path)
    with open(path, "rb") as f:
        data = f.read()
    if zipfile.is_zipfile(io.BytesIO(data)):
        try:
            scan_zip(data, path, hits, 0)
            return
        except zipfile.BadZipFile:
            pass
    if PATTERN.search(data):
        hits.append("%s: bytes name a testFixtures variant or product" % path)


def main(argv):
    if not argv:
        sys.stderr.write("usage: check-release-no-testfixtures.py <file-or-dir> [...]\n")
        return 2
    files = []
    for arg in argv:
        if not os.path.exists(arg):
            sys.stderr.write("missing path: %s\n" % arg)
            return 2
        if os.path.isdir(arg):
            for root, _dirs, names in os.walk(arg):
                for name in sorted(names):
                    files.append(os.path.join(root, name))
        else:
            files.append(arg)
    hits, scanned = [], []
    for path in files:
        scan_file(path, hits, scanned)
    for hit in hits:
        print("HIT " + hit)
    print("scanned files=%d hits=%d" % (len(scanned), len(hits)))
    if not scanned:
        print("RESULT FAIL: nothing scanned")
        return 1
    if hits:
        print("RESULT FAIL")
        return 1
    print("RESULT PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
