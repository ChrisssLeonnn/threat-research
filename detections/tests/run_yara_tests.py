"""Compare YARA matches on the synthetic fixtures with expected.json. Exit code 1 on any difference."""
import json
import pathlib
import sys

import yara

HERE = pathlib.Path(__file__).resolve().parent
RULES = sorted((HERE.parent / "yara").glob("*.yar"))


def main() -> int:
    # One namespace per file, so a duplicated rule name in two files does not stop the run
    rules = yara.compile(filepaths={p.stem: str(p) for p in RULES})
    expected = json.loads((HERE / "expected.json").read_text(encoding="utf-8"))
    fixtures = {p.name: p for p in (HERE / "fixtures").iterdir() if p.is_file()}
    failed = 0

    for name in sorted(set(expected) ^ set(fixtures)):
        print(f"FAIL {name}: present only in {'expected.json' if name in expected else 'fixtures/'}")
        failed += 1

    for name in sorted(set(expected) & set(fixtures)):
        got = sorted(m.rule for m in rules.match(str(fixtures[name])))
        ok = got == sorted(expected[name])
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {got or 'no match'}" + ("" if ok else f" (expected {expected[name]})"))

    print(f"{len(RULES)} rule files, {len(fixtures)} fixtures, {failed} failures")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
