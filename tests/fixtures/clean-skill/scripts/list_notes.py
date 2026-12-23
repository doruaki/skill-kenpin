#!/usr/bin/env python3
"""List note files that do not start with a YYYY-MM-DD date prefix."""
import os
import re
import sys

DATE_PREFIX = re.compile(r"^\d{4}-\d{2}-\d{2}[-_ ]")


def main() -> int:
    folder = sys.argv[1] if len(sys.argv) > 1 else "."
    for name in sorted(os.listdir(folder)):
        if name.endswith(".md") and not DATE_PREFIX.match(name):
            print(name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
