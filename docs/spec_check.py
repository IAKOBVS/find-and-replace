#!/usr/bin/env python3
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
files = sorted((ROOT / "src").glob("*.c")) + sorted((ROOT / "include").glob("*.h"))
anchors = {}
errors = []

for path in files:
    text = path.read_text()
    for m in re.finditer(r"/\*\*([\s\S]*?)\*/", text):
        block = m.group(0)
        for am in re.finditer(r"@anchor\s+(spec_\w+)", block):
            anchor = am.group(1)
            if anchor in anchors:
                errors.append(f"duplicate anchor {anchor}: {anchors[anchor]} and {path}")
            else:
                anchors[anchor] = path
        if "@sideeffects" in block:
            errors.append(f"nonstandard @sideeffects in {path}")
        if re.search(r"@thread\s", block):
            errors.append(f"nonstandard @thread in {path}")
        if path.parent.name == "src":
            tail = text[m.end():m.end() + 1200]
            fn = re.search(r"(?m)^\s*(?:static\s+)?[A-Za-z_][\w\s\*]*\b([A-Za-z_]\w*)\s*\([^;{}]*\)", tail)
            if fn and "@anchor spec_" not in block:
                errors.append(f"missing spec anchor for {fn.group(1)} in {path}")

if errors:
    for e in errors:
        print(e, file=sys.stderr)
    sys.exit(1)
print(f"spec_check: {len(anchors)} unique anchors")
