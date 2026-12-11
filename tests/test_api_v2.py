"""HTTP tests for the newer API surface: dual-stack transactions, idempotent
retries, conflict reporting, snapshots, compaction and recovery."""

import json
import os
import tempfile
import threading
import unittest

from policy.store import Store
from server import PolicyServer


class NewAPITestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from policy.service import PolicyHandler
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

    def req(self, method, path, body=None, headers=None):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
            headers = dict(headers or {})
            headers.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        try:
            parsed = json.loads(data)
        except ValueError:
            parsed = data
        return resp.status, dict(resp.getheaders()), parsed

    def post_txn(self, ops, key=None, base=None, family=None, **kw):
        body = {"ops": ops}
        if key is not None:
            body["idempotency_key"] = key
        if base is not None:
            body["base_version"] = base
        if family is not None:
            body["family"] = family
        body.update(kw)
        return self.req("POST", "/v1/transactions", body)

    # -- transactions -----------------------------------------------------------

    def test_dual_stack_transaction(self):
        status, _, body = self.post_txn([
            {"family": "ipv4", "op": "replace", "cidr": "10.0.0.0/8",
             "record": {"plan": "gold"}},
            {"family": "ipv6", "op": "replace", "cidr": "2001:db8::/32",
             "record": {"plan": "v6"}},
        ])
        self.assertEqual(status, 201)
        vid = body["version"]["version"]
        self.assertFalse(body["replayed"])
        status, _, lookup = self.req(
            "GET", f"/v1/versions/{vid}/lookup?ip=10.1.2.3")
        self.assertEqual(lookup["record"], {"plan": "gold"})
        status, _, lookup = self.req(
            "GET", f"/v1/versions/{vid}/lookup?ip=2001:db8::1")
        self.assertEqual(lookup["record"], {"plan": "v6"})

    def test_idempotent_retry_and_mismatch(self):
        ops = [{"family": "ipv4", "op": "replace", "cidr": "10.0.0.0/8",
                "record": {"plan": "gold"}}]
        status, _, first = self.post_txn(ops, key="req-1")
        self.assertEqual(status, 201)
        status, _, second = self.post_txn(ops, key="req-1")
        self.assertEqual(status, 200)
        self.assertTrue(second["replayed"])
        self.assertEqual(first["version"], second["version"])
        status, _, err = self.post_txn(
            [{"family": "ipv4", "op": "replace", "cidr": "10.0.0.0/8",
              "record": {"plan": "silver"}}], key="req-1")
        self.assertEqual(status, 409)
        self.assertEqual(err["error"]["code"], "idempotency_conflict")

    def test_header_idempotency_key(self):
        status, _, first = self.req(
            "POST", "/v1/transactions",
            {"ops": [{"family": "ipv4", "op": "replace",
                      "cidr": "10.0.0.0/8", "record": {"a": 1}}]},
            headers={"Idempotency-Key": "hdr-1"})
        self.assertEqual(status, 201)
        status, _, second = self.req(
            "POST", "/v1/transactions",
            {"ops": [{"family": "ipv4", "op": "replace",
                      "cidr": "10.0.0.0/8", "record": {"a": 1}}]},
            headers={"Idempotency-Key": "hdr-1"})
        self.assertEqual(status, 200)
        self.assertEqual(first["version"], second["version"])

    def test_stale_base_conflict_reports_item(self):
        self.post_txn([{"family": "ipv4", "op": "replace",
                        "cidr": "10.0.0.0/8", "record": {"v": 1}}])
        self.post_txn([{"family": "ipv4", "op": "replace",
                        "cidr": "10.1.0.0/16", "record": {"other": True}}])
        status, _, err = self.post_txn(
            [{"family": "ipv4", "op": "replace", "cidr": "10.0.0.0/8",
              "record": {"v": 2}}], base=1)
        self.assertEqual(status, 409)
        self.assertEqual(err["error"]["code"], "conflict")
        self.assertEqual(err["error"]["base_version"], 1)
        self.assertEqual(err["error"]["latest_version"], 2)
        self.assertEqual(err["error"]["conflicts"][0]["cidr"], "10.0.0.0/8")

    def test_stale_base_clean_merge(self):
        self.post_txn([{"family": "ipv4", "op": "replace",
                        "cidr": "10.0.0.0/8", "record": {"v": 1}}])
        self.post_txn([{"family": "ipv4", "op": "replace",
                        "cidr": "192.168.0.0/16", "record": {"far": True}}])
        status, _, body = self.post_txn(
            [{"family": "ipv4", "op": "replace", "cidr": "10.0.0.0/8",
              "record": {"v": 2}}], base=1)
        self.assertEqual(status, 201)
        vid = body["version"]["version"]
        self.assertEqual(body["version"]["merged_onto"], 2)
        _, _, lookup = self.req("GET", f"/v1/versions/{vid}/lookup?ip=192.168.1.1")
        self.assertEqual(lookup["record"], {"far": True})

    def test_illegal_batch_rejected(self):
        status, _, err = self.post_txn([
            {"family": "ipv4", "op": "replace", "cidr": "10.0.0.0/8",
             "record": {"ok": 1}},
            {"family": "ipv6", "op": "replace", "cidr": "10.0.0.0/8",
             "record": {"bad": 1}},
        ])
        self.assertEqual(status, 422)
        self.assertEqual(err["error"]["code"], "batch_rejected")
        status, _, versions = self.req("GET", "/v1/versions")
        self.assertEqual(len(versions["versions"]), 1)  # init only

    # -- snapshots + compaction -------------------------------------------------

    def test_snapshot_survives_compaction_and_blocks_new_reads(self):
        for i in range(1, 6):
            self.post_txn([{"family": "ipv4", "op": "replace",
                            "cidr": f"10.{i}.0.0/16", "record": {"i": i}}])
        status, _, locked = self.req("POST", "/v1/versions/1/lock")
        self.assertEqual(status, 201)
        token = locked["snapshot"]
        status, _, compact = self.req("POST", "/v1/compact",
                                      {"floor_version": 3})
        self.assertEqual(status, 200)
        self.assertEqual(compact["floor_version"], 3)
        # new read below floor is rejected
        status, _, err = self.req("GET", "/v1/versions/1/lookup?ip=10.1.2.3")
        self.assertEqual(status, 409)
        self.assertEqual(err["error"]["code"], "below_floor")
        # snapshot read still works
        status, _, lookup = self.req(
            "GET", f"/v1/versions/1/lookup?ip=10.1.2.3&snapshot={token}")
        self.assertEqual(status, 200)
        self.assertEqual(lookup["record"], {"i": 1})
        # export of the pinned version still works
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", f"/v1/versions/1/export?snapshot={token}")
        resp = conn.getresponse()
        blob = resp.read()
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertGreater(len(blob), 100)
        self.assertTrue(blob.startswith(b"\x00\x00"))
        # release
        status, _, released = self.req(
            "POST", f"/v1/snapshots/{token}/unlock")
        self.assertEqual(status, 200)
        self.assertEqual(released["version"], 1)
        status, _, err = self.req(
            "GET", f"/v1/versions/1/lookup?ip=10.1.2.3&snapshot={token}")
        self.assertEqual(status, 409)

    def test_compact_keep_and_list(self):
        for i in range(1, 5):
            self.post_txn([{"family": "ipv4", "op": "replace",
                            "cidr": f"10.{i}.0.0/16", "record": {"i": i}}])
        status, _, compact = self.req("POST", "/v1/compact", {"keep": 2})
        self.assertEqual(status, 200)
        status, _, body = self.req("GET", "/v1/versions")
        self.assertEqual([v["version"] for v in body["versions"]], [3, 4])

    def test_new_transaction_below_floor_rejected(self):
        for i in range(1, 4):
            self.post_txn([{"family": "ipv4", "op": "replace",
                            "cidr": f"10.{i}.0.0/16", "record": {"i": i}}])
        self.req("POST", "/v1/compact", {"floor_version": 3})
        status, _, err = self.post_txn(
            [{"family": "ipv4", "op": "replace", "cidr": "12.0.0.0/8",
              "record": {"x": 1}}], base=1)
        self.assertEqual(status, 409)
        self.assertEqual(err["error"]["code"], "below_floor")

    # -- recovery ---------------------------------------------------------------

    def test_recover_and_status(self):
        self.post_txn([{"family": "ipv4", "op": "replace",
                        "cidr": "10.0.0.0/8", "record": {"v": 1}}])
        status, _, body = self.req("POST", "/v1/recover")
        self.assertEqual(status, 200)
        self.assertEqual(body["recovery"]["latest_version"], 1)
        status, _, status_body = self.req("GET", "/v1/status")
        self.assertEqual(status_body["latest_version"], 1)
        self.assertEqual(status_body["floor_version"], 0)


class StoreRecoveryHTTPTest(unittest.TestCase):
    """A server started on a data directory with a torn journal tail comes
    up healthy, reports the truncation offset and keeps confirmed versions."""

    def test_server_starts_on_damaged_directory(self):
        import http.client
        from policy.service import PolicyHandler

        with tempfile.TemporaryDirectory() as tmp:
            store = Store(tmp)
            store.transaction(None, [
                {"family": "ipv4", "op": "replace", "cidr": "10.0.0.0/8",
                 "record": {"v": 1}}], idempotency_key="k")
            store.close()
            journal = os.path.join(tmp, "journal.jsonl")
            with open(journal, "ab") as fh:
                fh.write(b'{"kind":"txn","vid":9,"base":1,')
            server = PolicyServer(("127.0.0.1", 0), PolicyHandler)
            server.store = Store(tmp)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/v1/status")
                status = conn.getresponse()
                body = json.loads(status.read())
                conn.close()
                self.assertEqual(status.status, 200)
                recovery = body["recovery"]
                self.assertIsNotNone(recovery["truncated_at"])
                self.assertEqual(recovery["latest_version"], 1)
                self.assertEqual(recovery["floor_version"], 0)
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/v1/lookup?ip=10.1.1.1")
                resp = conn.getresponse()
                body = json.loads(resp.read())
                conn.close()
                self.assertEqual(body["record"], {"v": 1})
            finally:
                server.shutdown()
                server.server_close()
                server.store.close()


if __name__ == "__main__":
    unittest.main()
