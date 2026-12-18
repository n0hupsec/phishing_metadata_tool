# -*- coding: utf-8 -*-
"""Child process for sandboxed single-file analysis."""

import json
import sys


def main():
    request = json.load(sys.stdin)
    from ..main import scan
    result = scan(
        [request["path"]],
        request.get("eml"),
        request.get("api_key"),
        request.get("password"),
        request.get("yara_rules"),
    )[0]
    json.dump(result, sys.stdout)


if __name__ == "__main__":
    main()
