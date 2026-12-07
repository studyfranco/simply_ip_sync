"""API and daemon-lifecycle STDD black-box tests for simply_ip_sync."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from run_blackbox import CTX, CanonicalClient, SyncDaemon, req


class ApiBlackboxTests(unittest.TestCase):
    @req("REQ-001")
    def test_health_and_readiness_probes(self) -> None:
        daemon = CTX["daemon"]
        unauth = CanonicalClient(daemon.base_url, "", "")
        for path in ("/health", "/healthz", "/ready", "/readyz"):
            status, _, data = unauth.request("GET", path, signed=False)
            self.assertEqual(status, 200, path)
            payload = json.loads(data.decode("utf-8"))
            self.assertEqual(payload, {"status": "ok", "service": "simply_ip_sync"})
            self.assertNotIn("version", payload)

    @req("REQ-002")
    def test_canonical_auth_replay_bound_ips_and_strict_json(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()

        status, _, _ = master.request("GET", "/api/auth/me", signed=False)
        self.assertEqual(status, 401)

        stale_ts = str(int(time.time()) - 900)
        status, _, _ = master.request("GET", "/api/auth/me", timestamp=stale_ts)
        self.assertEqual(status, 401)

        hdrs = master.sign_headers("GET", "/api/auth/me", b"", timestamp=str(int(time.time()) - 10))
        bare = dict(hdrs)
        bare["X-Signature-256"] = hdrs["X-Signature-256"].removeprefix("sha256=")
        status, _, _ = master.request("GET", "/api/auth/me", signed=False, extra_headers=bare)
        self.assertEqual(status, 401)

        status, _, _ = master.request("GET", "/api/auth/me", signed=False, extra_headers=hdrs)
        self.assertEqual(status, 200)
        status, _, _ = master.request("GET", "/api/auth/me", signed=False, extra_headers=hdrs)
        self.assertEqual(status, 401)

        # Strict JSON deny_unknown_fields and malformed path id (404 anti-oracle)
        status, _, _ = master.request(
            "POST",
            "/api/keys",
            json_body={"name": "bad", "unknown_field": True},
        )
        self.assertEqual(status, 400)
        status, _, _ = master.request("GET", "/api/keys/not-a-uuid")
        self.assertEqual(status, 404)

        # bound_ips evaluated after auth: bad signature returns 401 even from disallowed IP,
        # while valid signature from disallowed X-Forwarded-For returns 403.
        created = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-bound", "bound_ips": "198.51.100.0/24"},
        )
        key_id = created["key"]["id"]
        bound_client = CanonicalClient(
            daemon.base_url, created["plaintext_key"], created["plaintext_signing_secret"]
        )
        try:
            status, _, _ = bound_client.request(
                "GET",
                "/api/auth/me",
                signed=False,
                extra_headers={
                    "X-API-Key": created["plaintext_key"],
                    "X-Timestamp": str(int(time.time())),
                    "X-Signature-256": "sha256=" + "00" * 32,
                    "X-Forwarded-For": "203.0.113.99",
                },
            )
            self.assertEqual(status, 401)

            status, _, _ = bound_client.request(
                "GET",
                "/api/auth/me",
                extra_headers={"X-Forwarded-For": "203.0.113.99"},
            )
            self.assertEqual(status, 403)

            status, _, _ = bound_client.request(
                "GET",
                "/api/auth/me",
                extra_headers={"X-Forwarded-For": "198.51.100.42"},
            )
            self.assertEqual(status, 200)
        finally:
            master.json("DELETE", f"/api/keys/{key_id}", expected_status=(200, 204))

    @req("REQ-003", "REQ-005")
    def test_rbac_hierarchy_master_immutability_and_delegation(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()
        me = master.json("GET", "/api/auth/me")
        self.assertTrue(me["is_master"])
        master_id = me["id"]

        # Master immutability
        status, _, _ = master.request("POST", "/api/keys", json_body={"name": "m2", "is_master": True})
        self.assertEqual(status, 400)
        status, _, _ = master.request("DELETE", f"/api/keys/{master_id}")
        self.assertEqual(status, 403)
        status, _, _ = master.request("POST", f"/api/keys/{master_id}/rotate")
        self.assertEqual(status, 403)
        status, _, _ = master.request("POST", f"/api/keys/{master_id}/rotate-secret")
        self.assertEqual(status, 403)
        status, _, _ = master.request("PATCH", f"/api/keys/{master_id}", json_body={"name": "renamed"})
        self.assertEqual(status, 403)
        master.json("PATCH", f"/api/keys/{master_id}", {"bound_ips": "0.0.0.0/0,::/0"})

        parent_res = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-parent", "can_manage_keys": True},
        )
        parent_id = parent_res["key"]["id"]
        parent = CanonicalClient(
            daemon.base_url, parent_res["plaintext_key"], parent_res["plaintext_signing_secret"]
        )
        daughter_res = parent.json("POST", "/api/keys", {"name": "bb-daughter"})
        daughter_id = daughter_res["key"]["id"]
        daughter = CanonicalClient(
            daemon.base_url, daughter_res["plaintext_key"], daughter_res["plaintext_signing_secret"]
        )

        group = master.json(
            "POST",
            "/api/destination-groups",
            {
                "name": "bb-rbac-grp",
                "target_group_name": "grp",
                "cron_schedule": "0 * * * *",
            },
        )
        group_id = group["id"]

        try:
            # R4 scope elevation denied for Parent
            status, _, _ = parent.request(
                "POST", "/api/keys", json_body={"name": "bad-elev", "can_manage_sources": True}
            )
            self.assertEqual(status, 403)

            # Visibility oracle: Daughter cannot inspect Parent
            status, _, _ = daughter.request("GET", f"/api/keys/{parent_id}")
            self.assertEqual(status, 404)

            # Grant Parent can_manage + can_sync (no can_view_logs) on group
            master.json(
                "PUT",
                f"/api/keys/{parent_id}/permissions",
                {
                    "resource_type": "destination_group",
                    "resource_id": group_id,
                    "can_manage": True,
                    "can_sync": True,
                    "can_view_logs": False,
                },
            )

            # Parent cannot self-widen can_view_logs or delegate unheld verb (R1/R7)
            status, _, _ = parent.request(
                "PUT",
                f"/api/keys/{parent_id}/permissions",
                json_body={
                    "resource_type": "destination_group",
                    "resource_id": group_id,
                    "can_manage": True,
                    "can_sync": True,
                    "can_view_logs": True,
                },
            )
            self.assertEqual(status, 403)
            status, _, _ = parent.request(
                "PUT",
                f"/api/keys/{daughter_id}/permissions",
                json_body={
                    "resource_type": "destination_group",
                    "resource_id": group_id,
                    "can_view_logs": True,
                },
            )
            self.assertEqual(status, 403)

            # Parent delegates held can_sync to Daughter, inspects, and revokes (R6)
            perm = parent.json(
                "PUT",
                f"/api/keys/{daughter_id}/permissions",
                {
                    "resource_type": "destination_group",
                    "resource_id": group_id,
                    "can_sync": True,
                },
            )
            perms = daughter.json("GET", f"/api/keys/{daughter_id}/permissions")
            self.assertTrue(any(p["id"] == perm["id"] and p["can_sync"] for p in perms))
            parent.json(
                "DELETE",
                f"/api/keys/{daughter_id}/permissions/{perm['id']}",
                expected_status=204,
            )
        finally:
            master.json("DELETE", f"/api/destination-groups/{group_id}", expected_status=204)
            master.json("DELETE", f"/api/keys/{parent_id}", expected_status=204)

    @req("REQ-004")
    def test_key_lifecycle_rotation_and_owned_resource_conflict(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()

        owner_res = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-owner", "can_manage_vaults": True},
        )
        owner_id = owner_res["key"]["id"]
        old_key = owner_res["plaintext_key"]
        old_secret = owner_res["plaintext_signing_secret"]
        owner = CanonicalClient(daemon.base_url, old_key, old_secret)

        # Listing scope: Daughter only sees self
        listed = owner.json("GET", "/api/keys")
        self.assertEqual([k["id"] for k in listed], [owner_id])

        # Rotation invalidates old credentials immediately
        rot_key = master.json("POST", f"/api/keys/{owner_id}/rotate")
        new_key = rot_key["plaintext_key"]
        status, _, _ = CanonicalClient(daemon.base_url, old_key, old_secret).request("GET", "/api/auth/me")
        self.assertEqual(status, 401)
        rot_sec = master.json("POST", f"/api/keys/{owner_id}/rotate-secret")
        new_secret = rot_sec["plaintext_signing_secret"]
        status, _, _ = CanonicalClient(daemon.base_url, new_key, old_secret).request("GET", "/api/auth/me")
        self.assertEqual(status, 401)

        rotated_owner = CanonicalClient(daemon.base_url, new_key, new_secret)
        vault = rotated_owner.json(
            "POST",
            "/api/vaults",
            {
                "name": "bb-owned-vault",
                "target_url": CTX["vault"].base_url,
                "api_key": "vk",
                "signing_secret": "vs",
            },
        )
        vault_id = vault["id"]

        try:
            # RBAC §6 pre-flight 409 Conflict with owned_resources while vault exists
            status, _, data = master.request("DELETE", f"/api/keys/{owner_id}")
            self.assertEqual(status, 409)
            body = json.loads(data.decode("utf-8"))
            self.assertTrue(any(r["id"] == vault_id for r in body["owned_resources"]))
        finally:
            master.json("DELETE", f"/api/vaults/{vault_id}", expected_status=204)
            master.json("DELETE", f"/api/keys/{owner_id}", expected_status=204)

    @req("REQ-006", "REQ-007")
    def test_vaults_destination_groups_feeds_and_validation(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()
        vault_srv = CTX["vault"]
        feed_srv = CTX["feeds"]

        v = master.json(
            "POST",
            "/api/vaults",
            {
                "name": "bb-v-crud",
                "target_url": vault_srv.base_url,
                "api_key": vault_srv.expected_api_key,
                "signing_secret": vault_srv.expected_secret,
            },
        )
        self.assertNotIn("api_key", v)
        self.assertNotIn("signing_secret", v)
        status, _, _ = master.request(
            "POST",
            "/api/vaults",
            json_body={
                "name": "bb-v-crud",
                "target_url": vault_srv.base_url,
                "api_key": "k",
                "signing_secret": "s",
            },
        )
        self.assertEqual(status, 409)

        # Invalid cron / mode rejected 400
        status, _, _ = master.request(
            "POST",
            "/api/destination-groups",
            json_body={"name": "bad", "target_group_name": "g", "cron_schedule": "not-a-cron"},
        )
        self.assertEqual(status, 400)
        status, _, _ = master.request(
            "POST",
            "/api/destination-groups",
            json_body={
                "name": "badmode",
                "target_group_name": "g",
                "cron_schedule": "0 * * * *",
                "mode": "invalid_mode",
            },
        )
        self.assertEqual(status, 400)

        grp = master.json(
            "POST",
            "/api/destination-groups",
            {
                "name": "bb-grp-crud",
                "target_group_name": "TargetA",
                "cron_schedule": "0 * * * *",
                "targets": [{"vault_endpoint_id": v["id"], "target_group_name": None}],
            },
        )
        grp_id = grp["id"]
        try:
            # Invalid JSON_PATH selector rejected 400
            status, _, _ = master.request(
                "POST",
                f"/api/destination-groups/{grp_id}/feeds",
                json_body={
                    "name": "bad-json-feed",
                    "source_url": feed_srv.base_url + "/feed.json",
                    "parser_type": "JSON_PATH",
                    "parser_config_json": json.dumps({"array_path": "data", "target_address": "ip"}),
                },
            )
            self.assertEqual(status, 400)

            f = master.json(
                "POST",
                f"/api/destination-groups/{grp_id}/feeds",
                {
                    "name": "ok-json-feed",
                    "source_url": feed_srv.base_url + "/feed.json",
                    "parser_type": "JSON_PATH",
                    "parser_config_json": json.dumps({"array_path": "data", "target_address": "$.ip"}),
                },
            )
            self.assertEqual(f["destination_group_id"], grp_id)
            master.json(
                "PATCH",
                f"/api/destination-groups/{grp_id}/feeds/{f['id']}",
                {"name": "ok-json-feed-renamed"},
            )
            master.json("DELETE", f"/api/destination-groups/{grp_id}", expected_status=204)
        finally:
            master.json("DELETE", f"/api/vaults/{v['id']}", expected_status=204)

    @req("REQ-008")
    def test_dry_run_test_fetch_and_ssrf_block(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()
        feed_srv = CTX["feeds"]

        before_audits = len(master.json("GET", "/api/audit-logs?limit=1000"))
        preview = master.json(
            "POST",
            "/api/sources/test-fetch",
            {
                "source_url": feed_srv.base_url + "/sample75.txt",
                "parser_type": "REGEX_LINE",
                "parser_config_json": None,
            },
        )
        self.assertEqual(preview["status"], "SUCCESS")
        self.assertEqual(preview["total_extracted"], 75)
        self.assertEqual(len(preview["sample"]), 50)
        self.assertTrue(preview["truncated"])
        after_audits = len(master.json("GET", "/api/audit-logs?limit=1000"))
        self.assertEqual(before_audits, after_audits)

        # Separate daemon with default SSRF enforcement (ALLOW_PRIVATE_INGEST_URLS_FOR_TEST=false)
        ssrf_daemon = SyncDaemon(CTX["binary"], allow_private_ingest=False)
        ssrf_daemon.start()
        try:
            blocked = ssrf_daemon.client().json(
                "POST",
                "/api/sources/test-fetch",
                {
                    "source_url": feed_srv.base_url + "/regex.txt",
                    "parser_type": "REGEX_LINE",
                    "parser_config_json": None,
                },
            )
            self.assertEqual(blocked["status"], "FAILED")
            self.assertIn("restricted/private", blocked["error"] or "")
        finally:
            ssrf_daemon.stop()

    @req("REQ-009")
    def test_external_ingestion_bogon_filtering_and_vault_delivery(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()
        vault_srv = CTX["vault"]
        feed_srv = CTX["feeds"]
        vault_srv.batch_requests.clear()

        v = master.json(
            "POST",
            "/api/vaults",
            {
                "name": "bb-v-ingest",
                "target_url": vault_srv.base_url,
                "api_key": vault_srv.expected_api_key,
                "signing_secret": vault_srv.expected_secret,
            },
        )
        grp = master.json(
            "POST",
            "/api/destination-groups",
            {
                "name": "bb-grp-ingest",
                "target_group_name": "ThreatBan",
                "cron_schedule": "0 * * * *",
                "mode": "full_replace",
                "skip_bogon_filtering": False,
                "targets": [{"vault_endpoint_id": v["id"], "target_group_name": None}],
            },
        )
        try:
            master.json(
                "POST",
                f"/api/destination-groups/{grp['id']}/feeds",
                {
                    "name": "bb-feed-regex",
                    "source_url": feed_srv.base_url + "/regex.txt",
                    "parser_type": "REGEX_LINE",
                },
            )
            master.json(
                "POST",
                f"/api/destination-groups/{grp['id']}/feeds",
                {
                    "name": "bb-feed-json",
                    "source_url": feed_srv.base_url + "/feed.json",
                    "parser_type": "JSON_PATH",
                    "parser_config_json": json.dumps({"array_path": "data", "target_address": "$.ip"}),
                },
            )
            res = master.json("POST", f"/api/destination-groups/{grp['id']}/trigger")
            self.assertEqual(res["status"], "SUCCESS")
            self.assertEqual(res["chunks_sent"], 1)
            self.assertEqual(len(vault_srv.batch_requests), 1)
            batch = vault_srv.batch_requests[0]
            self.assertEqual(batch["group_name"], "ThreatBan")
            self.assertEqual(batch["mode"], "full_replace")
            sent = {r["target_address"] for r in batch["records"]}
            self.assertEqual(sent, {"93.184.216.10", "93.184.216.11", "93.184.216.12"})
        finally:
            master.json("DELETE", f"/api/destination-groups/{grp['id']}", expected_status=204)
            master.json("DELETE", f"/api/vaults/{v['id']}", expected_status=204)

    @req("REQ-010")
    def test_inter_vault_delta_sync_and_tombstone_propagation(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()
        vault_srv = CTX["vault"]
        vault_srv.batch_requests.clear()
        vault_srv.ip_queries.clear()
        vault_srv.initial_records = [
            {
                "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
                "target_address": "93.184.216.20/32",
                "group_name": "SourceGrp",
                "cause": "bad-actor",
                "is_deleted": False,
                "deleted_at": None,
                "created_at": "2026-12-01T00:00:00",
                "updated_at": "2026-12-01T00:00:00",
                "last_seen_at": "2026-12-01T00:00:00",
            },
            {
                "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
                "target_address": "93.184.216.21/32",
                "group_name": "SourceGrp",
                "cause": "expired",
                "is_deleted": True,
                "deleted_at": "2026-12-02T00:00:00",
                "created_at": "2026-12-01T00:00:00",
                "updated_at": "2026-12-02T00:00:00",
                "last_seen_at": "2026-12-01T00:00:00",
            },
            {
                "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3",
                "target_address": "10.0.0.99/32",
                "group_name": "SourceGrp",
                "cause": "bogon",
                "is_deleted": False,
                "deleted_at": None,
                "created_at": "2026-12-01T00:00:00",
                "updated_at": "2026-12-01T00:00:00",
                "last_seen_at": "2026-12-01T00:00:00",
            },
        ]
        vault_srv.delta_records = [
            {
                "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa4",
                "target_address": "93.184.216.22/32",
                "group_name": "SourceGrp",
                "cause": "delta-new",
                "is_deleted": False,
                "deleted_at": None,
                "created_at": "2026-12-03T00:00:00",
                "updated_at": "2026-12-03T00:00:00",
                "last_seen_at": "2026-12-03T00:00:00",
            }
        ]

        v = master.json(
            "POST",
            "/api/vaults",
            {
                "name": "bb-v-sync",
                "target_url": vault_srv.base_url,
                "api_key": vault_srv.expected_api_key,
                "signing_secret": vault_srv.expected_secret,
            },
        )
        # Supplying forbidden mode field rejected 400
        status, _, _ = master.request(
            "POST",
            "/api/sync-tasks",
            json_body={
                "name": "bad-mode-task",
                "source_vault_id": v["id"],
                "source_group_name": "SourceGrp",
                "target_group_name": "ReplicaGrp",
                "cron_schedule": "0 * * * *",
                "mode": "full_replace",
            },
        )
        self.assertEqual(status, 400)

        task = master.json(
            "POST",
            "/api/sync-tasks",
            {
                "name": "bb-sync-task",
                "source_vault_id": v["id"],
                "source_group_name": "SourceGrp",
                "target_group_name": "ReplicaGrp",
                "cron_schedule": "0 * * * *",
                "targets": [{"vault_endpoint_id": v["id"], "target_group_name": None}],
            },
        )
        self.assertEqual(task["mode"], "upsert")
        self.assertIsNone(task["last_sync_at"])
        try:
            r1 = master.json("POST", f"/api/sync-tasks/{task['id']}/trigger")
            self.assertEqual(r1["status"], "SUCCESS")
            self.assertEqual(len(vault_srv.batch_requests), 1)
            recs1 = {r["target_address"]: r for r in vault_srv.batch_requests[0]["records"]}
            self.assertEqual(set(recs1.keys()), {"93.184.216.20/32", "93.184.216.21/32"})
            self.assertTrue(recs1["93.184.216.21/32"].get("is_deleted"))

            updated_task = master.json("GET", f"/api/sync-tasks/{task['id']}")
            self.assertIsNotNone(updated_task["last_sync_at"])

            r2 = master.json("POST", f"/api/sync-tasks/{task['id']}/trigger")
            self.assertEqual(r2["status"], "SUCCESS")
            self.assertTrue(any("since=" in q for q in vault_srv.ip_queries))
            self.assertEqual(
                {r["target_address"] for r in vault_srv.batch_requests[1]["records"]},
                {"93.184.216.22/32"},
            )
        finally:
            master.json("DELETE", f"/api/sync-tasks/{task['id']}", expected_status=204)
            master.json("DELETE", f"/api/vaults/{v['id']}", expected_status=204)

    @req("REQ-011", "REQ-012")
    def test_sync_logs_audit_logs_and_settings_rbac(self) -> None:
        daemon = CTX["daemon"]
        master = daemon.client()
        d_res = master.json("POST", "/api/keys", {"name": "bb-logs-key", "can_manage_vaults": True})
        d_id = d_res["key"]["id"]
        d_client = CanonicalClient(
            daemon.base_url, d_res["plaintext_key"], d_res["plaintext_signing_secret"]
        )

        # Daughter creates and deletes a resource, then key itself is deleted
        temp_v = d_client.json(
            "POST",
            "/api/vaults",
            {
                "name": "bb-ephemeral-v",
                "target_url": CTX["vault"].base_url,
                "api_key": "k",
                "signing_secret": "s",
            },
        )
        master.json("DELETE", f"/api/vaults/{temp_v['id']}", expected_status=204)

        status, _, _ = d_client.request("GET", "/api/audit-logs")
        self.assertEqual(status, 403)
        status, _, _ = d_client.request("GET", "/api/settings")
        self.assertEqual(status, 403)
        self.assertEqual(d_client.json("GET", "/api/sync-logs"), [])

        master.json("DELETE", f"/api/keys/{d_id}", expected_status=204)

        audits = master.json("GET", "/api/audit-logs?action=VAULT_CREATE")
        self.assertTrue(
            any(a["api_key_name"] == "bb-logs-key" and a["target_resource"] == "bb-ephemeral-v" for a in audits)
        )
        settings = master.json("GET", "/api/settings")
        self.assertTrue(settings["encryption_enabled"])
        self.assertGreaterEqual(settings["api_key_count"], 1)

    @req("REQ-015")
    def test_encryption_key_canary_rejects_mismatched_key(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sis-canary-") as tmpdir:
            db_path = Path(tmpdir) / "canary.db"
            d1 = SyncDaemon(CTX["binary"], encryption_key="c3" * 32, db_path=db_path)
            d1.start()
            d1.stop(keep_tmpdir=True)

            d2 = SyncDaemon(CTX["binary"], encryption_key="d4" * 32, db_path=db_path)
            code, output = d2.run_expect_failure()
            self.assertNotEqual(code, 0)
            self.assertIn("canary FAILED", output)
