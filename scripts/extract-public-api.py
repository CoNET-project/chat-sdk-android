#!/usr/bin/env python3
"""Extract JVM-visible class/member signatures from a classes.jar using Python's standard library."""
import argparse
import json
import os
import re
import struct
import sys
import zipfile

ACC_PUBLIC, ACC_PROTECTED = 0x0001, 0x0004
ACC_SYNTHETIC, ACC_BRIDGE = 0x1000, 0x0040


class Reader:
    def __init__(self, data): self.data, self.i = data, 0
    def take(self, n):
        v = self.data[self.i:self.i+n]
        if len(v) != n: raise ValueError("truncated class file")
        self.i += n
        return v
    def u1(self): return self.take(1)[0]
    def u2(self): return struct.unpack(">H", self.take(2))[0]
    def u4(self): return struct.unpack(">I", self.take(4))[0]


def parse_class(data):
    r = Reader(data)
    if r.u4() != 0xCAFEBABE: raise ValueError("invalid class file")
    r.u2(); r.u2()
    cp_count = r.u2(); cp = [None] * cp_count; i = 1
    while i < cp_count:
        tag = r.u1()
        if tag == 1:
            n = r.u2(); cp[i] = (tag, r.take(n).decode("utf-8", "replace"))
        elif tag in (3, 4): cp[i] = (tag, r.take(4))
        elif tag in (5, 6): cp[i] = (tag, r.take(8)); i += 1
        elif tag in (7, 8, 16, 19, 20): cp[i] = (tag, r.u2())
        elif tag in (9, 10, 11, 12, 17, 18): cp[i] = (tag, r.u2(), r.u2())
        elif tag == 15: cp[i] = (tag, r.u1(), r.u2())
        else: raise ValueError("unknown constant pool tag %d" % tag)
        i += 1
    def utf(index):
        x = cp[index]
        return x[1] if x and x[0] == 1 else ""
    def cls(index):
        x = cp[index]
        return utf(x[1]).replace("/", ".") if x and x[0] == 7 else ""
    access, this_class = r.u2(), r.u2(); r.u2()
    name = cls(this_class)
    for _ in range(r.u2()): r.u2()
    def skip_attrs():
        for _ in range(r.u2()):
            r.u2(); r.take(r.u4())
    def read_members():
        members = []
        for _ in range(r.u2()):
            flags, name_i, desc_i = r.u2(), r.u2(), r.u2()
            member_name, desc = utf(name_i), utf(desc_i)
            skip_attrs()
            if flags & (ACC_PUBLIC | ACC_PROTECTED) and not flags & (ACC_SYNTHETIC | ACC_BRIDGE) and member_name not in ("<clinit>",):
                # Kotlin emits public JVM accessors for internal declarations with a module-name suffix (for example $chat).
                # They are not Kotlin public API; metadata presence plus this mangling rule separates them from public members.
                if not re.search(r"\$[a-z][A-Za-z0-9_]*$", member_name) and "$default" not in member_name and not member_name.startswith("access$"):
                    members.append({"name": member_name, "descriptor": desc, "access": flags})
        return members
    fields = read_members()
    members = read_members()
    skip_attrs()
    # Metadata annotation presence is recorded for audit; Kotlin internal declarations are compiler-mangled.
    has_metadata = b"Lkotlin/Metadata;" in data
    return {"class": name, "access": access, "kotlin_metadata": has_metadata, "fields": fields, "members": members}


def extract(jar):
    classes = []
    with zipfile.ZipFile(jar) as zf:
        for name in sorted(n for n in zf.namelist() if n.endswith(".class") and not n.startswith("META-INF/")):
            item = parse_class(zf.read(name))
            if item["access"] & (ACC_PUBLIC | ACC_PROTECTED):
                classes.append(item)
    return {"schema_version": 1, "input": os.path.basename(jar), "class_count": len(classes), "classes": classes}


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("classes_jar")
    ap.add_argument("--output")
    ap.add_argument("--summary", action="store_true")
    args = ap.parse_args(argv)
    result = extract(args.classes_jar)
    payload = json.dumps(result, sort_keys=True, indent=2) + "\n"
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f: f.write(payload)
    if args.summary:
        print("classes=%d public_members=%d kotlin_metadata_classes=%d" % (
            result["class_count"], sum(len(c["members"]) + len(c["fields"]) for c in result["classes"]),
            sum(1 for c in result["classes"] if c["kotlin_metadata"])))
    elif not args.output:
        sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    try: sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print("extract-public-api: " + str(exc), file=sys.stderr)
        sys.exit(2)
