#!/usr/bin/env python3
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def unit_tests() -> tuple[list[Path], set[str]]:
    root = ROOT / "tests" / "unit"
    tests = sorted(root.glob("src/*/*.c")) + sorted(root.glob("include/*/*.c"))
    return tests, {test.stem for test in tests}


def main() -> int:
    files = sorted((ROOT / "src").glob("*.c")) + sorted((ROOT / "include").glob("*.h"))
    anchors: dict[str, Path] = {}
    errors: list[str] = []
    tests, test_stems = unit_tests()

    for path in files:
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"/\*\*([\s\S]*?)\*/", text):
            block = match.group(0)
            for anchor_match in re.finditer(r"@anchor\s+(spec_\w+)", block):
                anchor = anchor_match.group(1)
                if anchor in anchors:
                    errors.append(f"duplicate anchor {anchor}: {anchors[anchor]} and {path}")
                else:
                    anchors[anchor] = path
            if "@sideeffects" in block:
                errors.append(f"nonstandard @sideeffects in {path}")
            if re.search(r"@thread\s", block):
                errors.append(f"nonstandard @thread in {path}")
            if path.parent.name == "src":
                tail = text[match.end():match.end() + 1200]
                fn = re.search(
                    r"(?m)^\s*(?:static\s+)?[A-Za-z_][\w\s\*]*\b([A-Za-z_]\w*)\s*\([^;{}]*\)",
                    tail,
                )
                if fn and "@anchor spec_" not in block:
                    name = fn.group(1)
                    if name:
                        errors.append(f"missing spec anchor for {name} in {path}")

    anchor_names = {anchor[len("spec_"):] for anchor in anchors}
    for stem in sorted(test_stems - anchor_names):
        errors.append(f"unit test {stem}.c has no spec_{stem} anchor")
    for name in sorted(anchor_names - test_stems):
        errors.append(f"anchor spec_{name} has no {name}.c unit test")

    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f"spec_check: {len(anchors)} unique anchors, {len(tests)} unit tests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
