import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


SAMPLE = Path(__file__).with_name("machines.json")
ADVISORIES = SAMPLE.with_name("advisories.json")
SEVERITIES = ("critical", "high", "medium", "low")


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def load_inventory(path):
    rows = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    if not isinstance(rows, list):
        raise ValueError("expected a machine array")
    fleet = {}
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or row.keys() != {"id", "software"}:
            raise ValueError(f"invalid machine at index {index}")
        name = row["id"]
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", name):
            raise ValueError(f"invalid machine ID at index {index}")
        if name in fleet or not isinstance(row["software"], list):
            raise ValueError(f"duplicate ID or invalid software array for {name}")
        running = []
        for i, item in enumerate(row["software"]):
            if not isinstance(item, dict) or item.keys() != {"product", "version", "running"}:
                raise ValueError(f"invalid software fields on {name} at index {i}")
            product, version = item["product"], item["version"]
            if not (isinstance(product, str) and product.strip() and
                    isinstance(version, str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", version) and
                    isinstance(item["running"], bool)):
                raise ValueError(f"invalid software values on {name} at index {i}")
            if item["running"]:
                running.append({"product": product, "version": version})
        fleet[name] = {"id": name, "software": running}
    return fleet


def version_key(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", value):
        raise ValueError("expected numeric dotted version")
    parts = list(map(int, value.split(".")))
    while parts and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def load_advisories(path):
    rows = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    if not isinstance(rows, list):
        raise ValueError("expected an advisory array")
    seen = set()
    by_product = {}
    for i, row in enumerate(rows):
        if (not isinstance(row, dict) or
                row.keys() != {"id", "product", "introduced", "fixed", "severity"} or
                not all(isinstance(v, str) and v.strip() for v in row.values()) or
                row["id"] in seen or row["severity"] not in SEVERITIES):
            raise ValueError(f"invalid or duplicate advisory at index {i}")
        start, end = version_key(row["introduced"]), version_key(row["fixed"])
        if start >= end:
            raise ValueError(f"invalid advisory range at index {i}")
        seen.add(row["id"])
        by_product.setdefault(row["product"], []).append((start, end, row))
    return by_product


def find_matches(fleet, advisories):
    findings = []
    for machine, row in fleet.items():
        for item in row["software"]:
            installed = version_key(item["version"])
            for start, end, advisory in advisories.get(item["product"], []):
                if start <= installed < end:
                    findings.append({
                        "machine": machine, "product": item["product"],
                        "installed": item["version"], "advisory": advisory["id"],
                        "severity": advisory["severity"], "fixed": advisory["fixed"],
                    })
    return findings


def patch_queue(findings):
    groups = {}
    for row in findings:
        groups.setdefault((row["machine"], row["product"]), []).append(row)

    queue = []
    for (machine, product), rows in groups.items():
        severity = min((r["severity"] for r in rows), key=SEVERITIES.index)
        drivers = sorted({r["advisory"] for r in rows if r["severity"] == severity})
        queue.append({
            "machine": machine, "product": product,
            "installed": sorted({r["installed"] for r in rows}, key=lambda v: (version_key(v), v)),
            "fixed": max((r["fixed"] for r in rows), key=lambda v: (version_key(v), v)),
            "advisories": sorted({r["advisory"] for r in rows}),
            "severity": severity,
            "reason": f"Highest severity is {severity} from {', '.join(drivers)}.",
        })
    return sorted(queue, key=lambda r: (
        SEVERITIES.index(r["severity"]), r["machine"], r["product"]))


def make_server(path=SAMPLE, port=8080, advisories=ADVISORIES):
    fleet = load_inventory(path)
    findings = find_matches(fleet, load_advisories(advisories))
    patches = patch_queue(findings)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            route = self.path.partition("?")[0]
            status = 200
            if route == "/machines":
                data = list(fleet.values())
            elif route == "/findings":
                data = findings
            elif route == "/patches":
                data = patches
            elif route.startswith("/machines/") and route[10:] in fleet:
                data = fleet[route[10:]]
            else:
                status, data = 404, {"error": "not found"}
            body = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--inventory", type=Path, default=SAMPLE)
    parser.add_argument("--advisories", type=Path, default=ADVISORIES)
    args = parser.parse_args()
    try:
        with make_server(args.inventory, advisories=args.advisories) as server:
            server.serve_forever()
    except (ValueError, OSError) as error:
        parser.error(str(error))
    except KeyboardInterrupt:
        pass
