"""List every API operation a FortiAIGate's web console can call, and say what
changed against the list the tests hold.

The appliance publishes no API description, so the console's own scripts are the
source: this reads them (no login needed) and collects each method and path.
Run it against a new release to see what the client is missing:

    FAIG_URL=https://fortiaigate.example.com python scripts/console_operations.py
    python scripts/console_operations.py --write    # update the test's list

``FAIG_VERIFY_TLS=false`` or ``FAIG_CA_BUNDLE`` as for the client. Paths the
scripts build in unusual ways can be missed, so entries are never dropped by
``--write``; remove a retired one by hand."""

from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LIST = Path(__file__).resolve().parents[1] / "tests" / "data" / "console_operations.json"
VERBS = "GET|POST|PUT|PATCH|DELETE"
PATH = r"(?:/api)?/v1/[^`\"']*"


def fetch(url: str) -> str:
    verify = os.environ.get("FAIG_VERIFY_TLS", "true").lower() not in ("false", "0", "no")
    context = ssl.create_default_context(cafile=os.environ.get("FAIG_CA_BUNDLE") or None)
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(url, context=context, timeout=60) as resp:
        return str(resp.read().decode("utf-8", "replace"))


def scripts_of(base: str) -> list[str]:
    """Every script of the console, following the lazy-loaded ones."""
    assets = base.rstrip("/") + "/ui/assets/"
    name = re.compile(r"""["'`/]((?:index|k8s-platform-portal)-[\w\-.]+?\.js)""")
    todo = set(name.findall(fetch(base.rstrip("/") + "/ui/")))
    seen: dict[str, str] = {}
    with ThreadPoolExecutor(8) as pool:
        while todo:
            batch = sorted(todo)
            for script, text in zip(
                batch, pool.map(lambda n: fetch(assets + n), batch), strict=True
            ):
                seen[script] = text
            todo = {n for script in batch for n in name.findall(seen[script])} - set(seen)
    return [text for script, text in seen.items() if "vendor" not in script]


def operations(text: str) -> set[tuple[str, str]]:
    """The (method, path) pairs one script calls."""
    consts: dict[str, str] = {}
    pairs = re.findall(r"([\w$]+)=(`[^`]*`|\"[^\"\n]*\"|'[^'\n]*')", text)

    def resolve(value: str) -> str:
        return re.sub(r"\$\{([\w$]+)\}", lambda m: consts.get(m[1], m[0]), value)

    for _ in range(3):  # constants built from other constants
        for name, quoted in pairs:
            value = resolve(quoted[1:-1])
            if value.startswith(("/api/v1/", "/v1/")) and "${" not in value:
                consts.setdefault(name, value)
    found: set[tuple[str, str]] = set()
    call = (
        rf"(?:\.({VERBS})\(|[`\"'](get|post|put|patch|delete)[`\"'],)\s*"
        r"(`[^`]*`|\"[^\"]*\"|'[^']*'|[\w$]+)\s*[,)]"
    )
    for m in re.finditer(call, text):
        arg = m[3]
        path = resolve(arg[1:-1]) if arg[0] in "`\"'" else consts.get(arg)
        if path and path.startswith("/api/"):
            found.add(((m[1] or m[2]).upper(), path))
    for m in re.finditer(
        rf"[`\"']({PATH})[`\"']\s*,\s*\{{[^{{}}]{{0,80}}?method:\s*[`\"'](\w+)", text
    ):
        found.add((m[2].upper(), m[1]))
    return found


def normal(method: str, path: str) -> str | None:
    path = re.sub(r"\{[^}]*\}", "{}", path.split("?")[0]).rstrip("/")
    if "${" in path or path.endswith("csrf-token") or "/admin/{}" in path:
        return None
    return f"{method} {path}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--write", action="store_true", help="add new operations to the list")
    args = parser.parse_args()
    url = os.environ.get("FAIG_URL", "")
    if not url:
        print("set FAIG_URL", file=sys.stderr)
        return 2
    parts = urllib.parse.urlsplit(url if "://" in url else "https://" + url)
    found: set[str] = set()
    for text in scripts_of(f"{parts.scheme}://{parts.netloc}"):
        found |= {op for m, p in operations(text) if (op := normal(m, p))}
    known = set(json.loads(LIST.read_text())) if LIST.exists() else set()
    for op in sorted(found - known):
        print("new:", op)
    for op in sorted(known - found):
        print("not seen:", op)
    print(f"{len(found)} operations in the console, {len(known)} in the list")
    if args.write:
        LIST.write_text(json.dumps(sorted(known | found), indent=0) + "\n")
    return 1 if found - known and not args.write else 0


if __name__ == "__main__":
    raise SystemExit(main())
