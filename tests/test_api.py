"""End-to-end HTTP API tests, including rejection behaviour, export/import
round-trip and slow-download isolation."""

import http.client
import json
import socket
import threading
import time
import unittest

from policy.samples import build_samples
from policy.service import PolicyHandler
from policy.store import Store
from server import PolicyServer


class APITestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = PolicyServer(("127.0.0.1", 0), PolicyHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.server.store = Store()
        self.samples = build_samples()

    # -- helpers --------------------------------------------------------------

    def req(self, method, path, body=None, headers=None, timeout=10):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), data

    def req_json(self, method, path, body=None, **kw):
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        status, headers, data = self.req(method, path, body=body, **kw)
        return status, json.loads(data)

    def import_sample(self, name):
        return self.req("POST", "/v1/import?description=test",
                        body=self.samples[name]["data"])

    # -- basic flow -------------------------------------------------------------

    def test_health(self):
        status, body = self.req_json("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

    def test_import_valid_sample(self):
        status, body = self.req_json("POST", "/v1/import",
                                     body=self.samples["valid-v4-28bit"]["data"])
        self.assertEqual(status, 201)
        self.assertEqual(body["version"]["version"], 1)
        self.assertEqual(body["import"]["record_size"], 28)
        self.assertGreater(body["import"]["pointers_resolved"], 0)

        status, body = self.req_json("GET", "/v1/versions/1/lookup?ip=10.1.2.3")
        self.assertEqual(status, 200)
        self.assertEqual(body["record"]["country"], "CN")
        self.assertEqual(body["segment"], "10.1.0.0/16")

    def test_import_malformed_reports_offset_reason_and_survives(self):
        self.import_sample("valid-v4-28bit")
        _, versions_before = self.req_json("GET", "/v1/versions")
        for name, info in self.samples.items():
            if info["expect"] != "error":
                continue
            with self.subTest(sample=name):
                status, body = self.req_json("POST", "/v1/import", body=info["data"])
                self.assertEqual(status, 422)
                err = body["error"]
                self.assertEqual(err["code"], "invalid_mmdb")
                self.assertIsInstance(err["offset"], int)
                self.assertTrue(err["reason"])
                self.assertIn(info["reason"], err["reason"])
        # process alive, old versions unchanged
        status, body = self.req_json("GET", "/v1/versions")
        self.assertEqual(status, 200)
        self.assertEqual(body, versions_before)
        status, body = self.req_json("GET", "/healthz")
        self.assertTrue(body["ok"])

    def test_revision_flow(self):
        status, body = self.req_json("POST", "/v1/revisions", {
            "family": "ipv4",
            "description": "baseline",
            "ops": [
                {"op": "replace", "cidr": "10.0.0.0/8",
                 "record": {"plan": "gold", "tags": {"a": "1"}}},
                {"op": "replace", "cidr": "192.168.0.0/16",
                 "record": {"plan": "silver"}},
            ],
        })
        self.assertEqual(status, 201)
        vid = body["version"]["version"]

        status, body = self.req_json("POST", "/v1/revisions", {
            "family": "ipv4",
            "ops": [{"op": "merge", "cidr": "10.1.0.0/16",
                     "record": {"score": 90, "tags": {"b": "2"}}}],
        })
        self.assertEqual(status, 201)
        vid2 = body["version"]["version"]

        status, body = self.req_json(
            "GET", f"/v1/versions/{vid2}/lookup?ip=10.1.2.3")
        self.assertEqual(body["record"],
                         {"plan": "gold", "score": 90, "tags": {"a": "1", "b": "2"}})
        # old version still answers with the old record
        status, body = self.req_json("GET", f"/v1/versions/{vid}/lookup?ip=10.1.2.3")
        self.assertEqual(body["record"], {"plan": "gold", "tags": {"a": "1"}})

    def test_revision_illegal_cidr_rejects_batch(self):
        status, _ = self.req_json("POST", "/v1/revisions", {
            "family": "ipv4",
            "ops": [{"op": "replace", "cidr": "10.0.0.0/8", "record": {"a": 1}}],
        })
        self.assertEqual(status, 201)
        status, body = self.req_json("POST", "/v1/revisions", {
            "family": "ipv4",
            "ops": [
                {"op": "replace", "cidr": "172.16.0.0/12", "record": {"a": 2}},
                {"op": "replace", "cidr": "10.0.0.1/8", "record": {"a": 3}},
            ],
        })
        self.assertEqual(status, 422)
        self.assertEqual(body["error"]["code"], "batch_rejected")
        self.assertIn("ops[1]", body["error"]["message"])
        # no new version, and the valid op of the batch was not applied
        status, body = self.req_json("GET", "/v1/versions")
        self.assertEqual(len(body["versions"]), 2)  # init + first revision
        status, body = self.req_json("GET", "/v1/lookup?ip=172.16.1.1")
        self.assertIsNone(body["record"])

    def test_export_import_round_trip(self):
        self.req_json("POST", "/v1/revisions", {
            "family": "ipv4",
            "ops": [
                {"op": "replace", "cidr": "10.0.0.0/8",
                 "record": {"plan": "gold", "score": 7, "active": True}},
                {"op": "replace", "cidr": "10.1.0.0/16",
                 "record": {"plan": "gold", "score": 9, "active": False}},
            ],
        })
        self.req_json("POST", "/v1/revisions", {
            "family": "ipv6",
            "ops": [{"op": "replace", "cidr": "2001:db8::/32",
                     "record": {"plan": "v6"}}],
        })
        status, headers, blob = self.req("GET", "/v1/versions/2/export")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Content-Type"), "application/octet-stream")
        self.assertTrue(blob.startswith(b"") and len(blob) > 100)

        status, body = self.req_json("POST", "/v1/import?description=reimport",
                                     body=blob)
        self.assertEqual(status, 201)
        new_vid = body["version"]["version"]
        for ip in ("10.0.1.2", "10.1.2.3", "2001:db8::1"):
            _, a = self.req_json("GET", f"/v1/versions/2/lookup?ip={ip}")
            _, b = self.req_json("GET", f"/v1/versions/{new_vid}/lookup?ip={ip}")
            self.assertEqual(a["record"], b["record"], ip)

    def test_entries_endpoint(self):
        self.req_json("POST", "/v1/revisions", {
            "family": "ipv4",
            "ops": [{"op": "replace", "cidr": "10.0.0.0/8", "record": {"a": 1}}],
        })
        status, body = self.req_json("GET", "/v1/versions/1/entries?family=ipv4")
        self.assertEqual(status, 200)
        self.assertEqual(body["ipv4"]["total"], 1)
        self.assertEqual(body["ipv4"]["entries"][0]["network"], "10.0.0.0/8")

    def test_samples_endpoints(self):
        status, body = self.req_json("GET", "/v1/samples")
        self.assertEqual(status, 200)
        names = {s["name"] for s in body["samples"]}
        self.assertIn("valid-v4-28bit", names)
        self.assertIn("bad-truncated-tail", names)
        for sample in body["samples"]:
            status, headers, blob = self.req("GET", f"/v1/samples/{sample['name']}")
            self.assertEqual(status, 200)
            self.assertEqual(len(blob), sample["size"])
            # every mmdb sample behaves as advertised when imported; the
            # recovery fixtures are raw journal/import/compaction artifacts
            if sample["expect"] == "recovery":
                continue
            status, body = self.req_json("POST", "/v1/import", body=blob)
            if sample["expect"] == "ok":
                self.assertEqual(status, 201, sample["name"])
            else:
                self.assertEqual(status, 422, sample["name"])

    def test_unknown_version_404(self):
        status, body = self.req_json("GET", "/v1/versions/99/lookup?ip=1.2.3.4")
        self.assertEqual(status, 404)

    def test_bad_ip_400(self):
        status, body = self.req_json("GET", "/v1/lookup?ip=999.1.1.1")
        self.assertEqual(status, 400)

    def test_slow_download_does_not_block_reads_or_writes(self):
        # a version with some substance to export
        ops = [{"op": "replace", "cidr": "10.0.0.0/8",
                "record": {"plan": "gold", "blob": "x" * 500}}]
        for i in range(30):
            ops.append({"op": "replace", "cidr": f"11.{i}.0.0/16",
                        "record": {"plan": "s", "blob": "y" * 500}})
        status, body = self.req_json("POST", "/v1/revisions",
                                     {"family": "ipv4", "ops": ops})
        self.assertEqual(status, 201)

        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall(b"GET /v1/versions/1/export HTTP/1.0\r\nHost: x\r\n\r\n")
            sock.settimeout(5)
            first = sock.recv(1)  # read one byte, then stall
            self.assertTrue(first)

            start = time.monotonic()
            status, body = self.req_json("GET", "/v1/lookup?ip=10.1.2.3", timeout=5)
            self.assertEqual(status, 200)
            self.assertEqual(body["record"]["plan"], "gold")
            status, body = self.req_json("POST", "/v1/revisions", {
                "family": "ipv4",
                "ops": [{"op": "replace", "cidr": "12.0.0.0/8",
                         "record": {"plan": "new"}}],
            }, timeout=5)
            self.assertEqual(status, 201)
            elapsed = time.monotonic() - start
            self.assertLess(elapsed, 5, "slow export client blocked other requests")
        finally:
            sock.close()

        # server is healthy and the new revision is queryable
        status, body = self.req_json("GET", "/v1/lookup?ip=12.3.4.5")
        self.assertEqual(body["record"], {"plan": "new"})


if __name__ == "__main__":
    unittest.main()
