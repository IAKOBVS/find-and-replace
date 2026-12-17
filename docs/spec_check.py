#!/usr/bin/env python3
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST_ROOT = ROOT / "test"


def unit_tests() -> tuple[list[Path], set[str]]:
    tests = sorted(TEST_ROOT.glob("unit/src_*/*/*.c"))
    return tests, {test.stem for test in tests}


def layout_errors() -> list[str]:
    errors: list[str] = []
    for root in (TEST_ROOT / "unit", TEST_ROOT / "integration"):
        if not root.is_dir():
            errors.append(f"missing {root.relative_to(ROOT)}")
            continue
        for path in root.rglob("*.c"):
            if "build" in path.relative_to(TEST_ROOT).parts:
                continue
            parts = path.relative_to(TEST_ROOT).parts
            if len(parts) != 4 or parts[0] not in ("unit", "integration"):
                errors.append(f"test path has wrong shape: {path.relative_to(ROOT)}")
                continue
            directory, filename, function = parts[1], parts[2], parts[3]
            if not directory or "." in directory:
                errors.append(f"directory has extension: {path.relative_to(ROOT)}")
            if not filename or "." in filename:
                errors.append(f"file segment has extension: {path.relative_to(ROOT)}")
            if function == ".c" or not function.endswith(".c") or function[:-2] == "":
                errors.append(f"invalid function file: {path.relative_to(ROOT)}")
    old_units = sorted((ROOT / "tests" / "unit").rglob("*.c")) if (ROOT / "tests" / "unit").exists() else []
    if old_units:
        errors.append(f"old unit test sources remain: {len(old_units)} files")
    old_shell: list[Path] = []
    if (ROOT / "tests").exists():
        for path in (ROOT / "tests").glob("*/*.sh"):
            if re.search(r"(?m)^t_[A-Za-z0-9_]+\s*\(\)\s*\{", path.read_text(encoding="utf-8")):
                old_shell.append(path)
    if old_shell:
        errors.append(
            "old shell aggregate sources remain: "
            + ", ".join(str(path.relative_to(ROOT)) for path in old_shell)
        )
    return errors


def main() -> int:
    files = sorted((ROOT / "src").glob("*.c")) + sorted((ROOT / "include").glob("*.h"))
    anchors: dict[str, Path] = {}
    errors = layout_errors()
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
    integration = len(list((TEST_ROOT / "integration").glob("*/*/*.c")))
    print(
        f"spec_check: {len(anchors)} unique anchors, {len(tests)} unit tests, "
        f"{integration} integration cases"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
