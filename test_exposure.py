import json
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path

from exposure import ADVISORIES, find_matches, load_advisories, make_server, patch_queue


class InventoryTests(unittest.TestCase):
    def test_http(self):
        with make_server(port=0) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                def get(route, expected=200):
                    conn = HTTPConnection(*server.server_address, timeout=3)
                    try:
                        conn.request("GET", route)
                        response = conn.getresponse()
                        self.assertEqual(response.status, expected)
                        self.assertEqual(response.getheader("Content-Type"), "application/json")
                        return json.load(response)
                    finally:
                        conn.close()

                edge = {"id": "edge-01", "software": [
                    {"product": "Cloudberry", "version": "1.9"}]}
                worker = {"id": "worker-02", "software": [
                    {"product": "Cloudberry", "version": "1.10"},
                    {"product": "Inkstone", "version": "2.1"}]}
                self.assertEqual(get("/machines"), [edge, worker])
                self.assertEqual(get("/machines/edge-01"), edge)
                self.assertEqual(get("/machines/worker-02"), worker)
                self.assertEqual(get("/machines/missing", 404), {"error": "not found"})
                self.assertEqual([(p["machine"], p["product"], p["fixed"], p["severity"])
                                  for p in get("/patches")], [
                    ("edge-01", "Cloudberry", "1.10", "high"),
                    ("worker-02", "Inkstone", "2.2", "medium")])
                self.assertEqual(get("/findings"), [
                    {"machine": "edge-01", "product": "Cloudberry", "installed": "1.9",
                     "advisory": "DEMO-01", "severity": "high", "fixed": "1.10"},
                    {"machine": "worker-02", "product": "Inkstone", "installed": "2.1",
                     "advisory": "DEMO-02", "severity": "medium", "fixed": "2.2"},
                ])
            finally:
                server.shutdown()
                thread.join()

    def test_overlap_and_duplicates(self):
        row = dict(machine="b", product="P", installed="1.7", fixed="1.9",
                   severity="critical", advisory="A")
        other = dict(row, severity="low", advisory="B", fixed="1.10")
        self.assertEqual(patch_queue([other, row, row, dict(row, installed="1.8")]), [
            dict(machine="b", product="P", installed=["1.7", "1.8"], fixed="1.10",
                 severity="critical", advisories=["A", "B"],
                 reason="Highest severity is critical from A.")])

    def test_ties(self):
        row = dict(machine="b", product="P", installed="1.7", fixed="1.9",
                   severity="high", advisory="A")
        queue = patch_queue([dict(row, machine="a", severity="low"), row,
                             dict(row, machine="z", severity="critical"),
                             dict(row, machine="b", product="A"),
                             dict(row, machine="a", product="Z")])
        self.assertEqual([(p["machine"], p["product"]) for p in queue],
                         [("z", "P"), ("a", "Z"), ("b", "A"), ("b", "P"), ("a", "P")])

    def test_empty_queue(self):
        safe = {"a": {"software": [{"product": "Cloudberry", "version": "1.10"}]}}
        self.assertEqual(patch_queue(find_matches(safe, load_advisories(ADVISORIES))), [])
        self.assertEqual(patch_queue([]), [])

    def test_range(self):
        fleet = {"a": {"software": [
            {"product": "Cloudberry", "version": v}
            for v in ("1.8", "1.9", "1.9.3", "1.10", "1.10.0", "1.11")
        ] + [{"product": "Other", "version": "1.9"}]}}
        matches = find_matches(fleet, load_advisories(ADVISORIES))
        self.assertEqual([m["installed"] for m in matches], ["1.9", "1.9.3"])
        self.assertEqual(find_matches(fleet, {}), [])

    def test_invalid_advisories(self):
        row = json.loads(ADVISORIES.read_text(encoding="utf-8"))[0]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "invalid.json")
            for rows in ([row, row], [dict(row, severity="unknown")],
                         [dict(row, fixed="1.9.0")], [dict(row, introduced="1.11")],
                         [dict(row, fixed="next")]):
                path.write_text(json.dumps(rows), encoding="utf-8")
                with self.subTest(rows=rows), self.assertRaises(ValueError):
                    load_advisories(path)

    def test_invalid_snapshot(self):
        machine = {"id": "abc", "software": []}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "input.json")
            for data in ["[", "{}", "[{}]", json.dumps([machine, machine]),
                         '[{"id":"a","id":"b","software":[]}]',
                         *[json.dumps([{"id": "abc", "software": [
                             {"product": "X", "version": version, "running": flag}]}])
                           for version, flag in [("1", "false"), ("1.", False), (2, True)]]]:
                with self.subTest(data=data), self.assertRaises(ValueError):
                    path.write_text(data, encoding="utf-8")
                    with make_server(path, port=0):
                        self.fail("invalid snapshot accepted")
