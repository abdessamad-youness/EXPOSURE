"""Exercise the bundled sample over loopback and check the result."""
import json
import threading
from http.client import HTTPConnection

from exposure import make_server


def fetch(address, path):
    client = HTTPConnection(*address, timeout=5)
    try:
        client.request("GET", path)
        response = client.getresponse()
        if response.status != 200:
            raise RuntimeError(f"{path} returned HTTP {response.status}")
        data = json.load(response)
        print(path, json.dumps(data, indent=2))
        return data
    finally:
        client.close()


def main():
    with make_server(port=0) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            fleet = fetch(server.server_address, "/machines")
            for machine in fleet:
                if fetch(server.server_address, "/machines/" + machine["id"]) != machine:
                    raise RuntimeError("Inventory mismatch")
            findings = fetch(server.server_address, "/findings")
            patches = fetch(server.server_address, "/patches")
        finally:
            server.shutdown()
            thread.join()

    expected = [
        ("edge-01", "Cloudberry", "1.9", "DEMO-01", "high", "1.10"),
        ("worker-02", "Inkstone", "2.1", "DEMO-02", "medium", "2.2"),
    ]
    inventory = [(m["id"], s["product"], s["version"]) for m in fleet for s in m["software"]]
    if len(fleet) != 2 or inventory != [
        ("edge-01", "Cloudberry", "1.9"), ("worker-02", "Cloudberry", "1.10"),
        ("worker-02", "Inkstone", "2.1"),
    ]:
        raise RuntimeError("Unexpected running software")
    if [(f["machine"], f["product"], f["installed"], f["advisory"],
         f["severity"], f["fixed"]) for f in findings] != expected:
        raise RuntimeError("Unexpected findings")
    if [(p["machine"], p["product"], p["installed"], p["advisories"],
         p["severity"], p["fixed"]) for p in patches] != [
        (m, product, [version], [adv], severity, fix)
        for m, product, version, adv, severity, fix in expected
    ]:
        raise RuntimeError("Unexpected patch order or target")
    print("PASS: edge-01 Cloudberry 1.10, then worker-02 Inkstone 2.2")


if __name__ == "__main__":
    main()
