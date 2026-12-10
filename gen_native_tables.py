"""
Generate the C tables of enumerators and guest register offsets that the extension module exposes.

Usage: gen_native_tables.py OUTPUT OFFSETS_HEADER HEADER...

Only names are extracted; the C compiler fills in the values.
"""

import os
import re
import sys

ENUM = re.compile(r"\b(typedef\s+)?enum\s*(\w+)?\s*\{(.*?)\}\s*(\w+)?", re.S)


def enum_entries(text):
    text = re.sub(r"/\*.*?\*/|//[^\n]*", " ", text, flags=re.S)
    for typedef, tag, body, declarator in ENUM.findall(text):
        name = declarator if typedef else tag
        # Preprocessor conditionals inside the body are passed through.
        for part in re.split(r"^[ \t]*(#.*)$", body, flags=re.M):
            if part.startswith("#"):
                yield part
                continue
            for member in re.findall(r"(?:^|,)\s*(\w+)", part):
                yield f'\t{{"{name}", "{member}", {member}}},'


def offset_entries(text):
    for macro, arch, reg in re.findall(r"#define\s+(OFFSET_([^_\W]+)_(\w+))", text):
        yield f'\t{{"{arch}", "{reg.lower()}", {macro}}},'


def main(output, offsets, *headers):
    out = ['#include "%s"' % os.path.basename(h) for h in (*headers, offsets)]
    out.append("typedef struct { const char *group, *name; long long value; } PyvexTableEntry;")
    out.append("const PyvexTableEntry pyvex_enum_table[] = {")
    for header in headers:
        with open(header, encoding="utf-8", errors="replace") as fp:
            out += enum_entries(fp.read())
    out += ["\t{0, 0, 0},", "};", "const PyvexTableEntry pyvex_guest_offset_table[] = {"]
    with open(offsets, encoding="utf-8") as fp:
        out += offset_entries(fp.read())
    out += ["\t{0, 0, 0},", "};", ""]
    with open(output, "w", encoding="utf-8") as fp:
        fp.write("\n".join(out))


if __name__ == "__main__":
    main(*sys.argv[1:])
