"""Print pass/fail counts and the failing checks of a probe run JSON. Usage: python summarize_run.py <run.json>"""
import json
import sys

data = json.load(open(sys.argv[1], encoding="utf-8"))


def checks(node):
    # Probes write either a list of checks or nested dicts holding them.
    if isinstance(node, list):
        for item in node:
            yield from checks(item)
    elif isinstance(node, dict):
        if any(k in node for k in ("pass", "passed", "ok", "status")) and ("name" in node or "check" in node):
            yield node
        else:
            for value in node.values():
                yield from checks(value)


def passed(c):
    return c.get("pass") is True or c.get("passed") is True or c.get("ok") is True or str(c.get("status", "")).lower() in ("pass", "passed", "ok")


all_checks = list(checks(data))
good = [c for c in all_checks if passed(c)]
print(f"{len(good)}/{len(all_checks)} checks pass")
for c in all_checks:
    if not passed(c):
        print("FAIL", json.dumps(c, default=str)[:700])
