#!/usr/bin/env python3
"""
Test Suite for SSH & Telnet Security Monitor - Web UI Backend
Tests all view routes, REST API endpoints, security controls, and safe subprocess execution actions.
"""

import os
import sys
import json
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "web_ui"))

from app import app, compute_metrics, parse_normalized_events

class WebUITestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.testing = True
        cls.client = app.test_client()

    def test_01_metrics_computation(self):
        metrics = compute_metrics()
        self.assertIn("total_events", metrics)
        self.assertIn("successful_logins", metrics)
        self.assertIn("failed_logins", metrics)
        self.assertIn("ssh_events", metrics)
        self.assertIn("telnet_events", metrics)
        self.assertGreaterEqual(metrics["total_events"], 0)

    def test_02_html_routes(self):
        routes = ["/", "/monitoring", "/suspicious", "/timeline", "/timeline?ip=10.0.2.88", "/risk", "/reports"]
        for route in routes:
            res = self.client.get(route)
            self.assertEqual(res.status_code, 200, f"Route {route} returned status {res.status_code}")
            self.assertIn(b"<!DOCTYPE html>", res.data)

    def test_03_api_metrics(self):
        res = self.client.get("/api/metrics")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertIn("total_events", data)
        self.assertIn("suspicious_ips", data)

    def test_04_api_events_and_filtering(self):
        res = self.client.get("/api/events")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertIn("events", data)
        self.assertIn("total", data)
        self.assertIn("grand_total", data)

        # Filter by service
        res_ssh = self.client.get("/api/events?service=SSH")
        self.assertEqual(res_ssh.status_code, 200)
        data_ssh = json.loads(res_ssh.data)
        for e in data_ssh["events"]:
            self.assertEqual(e["service"], "SSH")

        # Filter by status
        res_failed = self.client.get("/api/events?status=FAILED")
        self.assertEqual(res_failed.status_code, 200)
        data_failed = json.loads(res_failed.data)
        for e in data_failed["events"]:
            self.assertEqual(e["status"], "FAILED")

    def test_05_api_charts(self):
        res = self.client.get("/api/charts")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertIn("status", data)
        self.assertIn("service", data)
        self.assertIn("risk", data)
        self.assertIn("top_ips", data)
        self.assertIn("top_users", data)
        self.assertIn("timeline", data)

    def test_06_api_suspicious(self):
        res = self.client.get("/api/suspicious")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertIn("sources", data)
        if data["sources"]:
            src = data["sources"][0]
            self.assertIn("ip", src)
            self.assertIn("fail_count", src)
            self.assertIn("risk_level", src)
            self.assertIn("bot_analysis", src)

    def test_07_api_timeline(self):
        events = parse_normalized_events()
        failed = [e for e in events if e["status"] == "FAILED"]
        if failed:
            test_ip = failed[0]["ip"]
            res = self.client.get(f"/api/timeline/{test_ip}")
            self.assertEqual(res.status_code, 200)
            data = json.loads(res.data)
            self.assertEqual(data["ip"], test_ip)
            self.assertIn("attempts", data)
            self.assertIn("min_gap", data)
            self.assertIn("max_gap", data)
            self.assertIn("avg_gap", data)

    def test_08_api_risk(self):
        res = self.client.get("/api/risk")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertIn("sources", data)

    def test_09_api_reports(self):
        res = self.client.get("/api/reports")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertIn("reports", data)

    def test_10_api_actions_export_csv(self):
        res = self.client.get("/api/actions/export-csv")
        self.assertEqual(res.status_code, 200)
        self.assertIn("text/csv", res.headers.get("Content-Type", ""))
        self.assertTrue(res.data.startswith(b"Timestamp,Epoch,Service"))

    def test_11_static_assets(self):
        assets = [
            "/static/css/style.css",
            "/static/js/chart.min.js",
            "/static/js/charts.js",
            "/static/js/dashboard.js"
        ]
        for asset in assets:
            res = self.client.get(asset)
            self.assertEqual(res.status_code, 200, f"Static asset {asset} returned {res.status_code}")

    def test_12_reports_view_and_download(self):
        # List reports first
        res = self.client.get("/api/reports")
        data = json.loads(res.data)
        if data["reports"]:
            sample_report = data["reports"][0]["filename"]
            # View report
            res_v = self.client.get(f"/api/reports/view/{sample_report}")
            self.assertEqual(res_v.status_code, 200)
            json_v = json.loads(res_v.data)
            self.assertIn("content", json_v)
            self.assertTrue(len(json_v["content"]) > 0)

            # Download report
            res_d = self.client.get(f"/api/reports/download/{sample_report}")
            self.assertEqual(res_d.status_code, 200)

    def test_13_security_path_traversal_protection(self):
        # Disallow non-txt/csv or path traversal attempts
        res1 = self.client.get("/api/reports/view/app.py")
        self.assertEqual(res1.status_code, 400)

        res2 = self.client.get("/api/reports/view/../../etc/passwd")
        self.assertIn(res2.status_code, [400, 404])

        res3 = self.client.get("/api/reports/download/something.exe")
        self.assertEqual(res3.status_code, 400)

    def test_14_timeline_invalid_or_missing_ip(self):
        res = self.client.get("/api/timeline/192.0.2.254")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertIn("error", data)
        self.assertEqual(data["intervals"], 0)
        self.assertEqual(len(data["attempts"]), 0)

    def test_15_empty_search_filtering(self):
        res = self.client.get("/api/events?search=nonexistent_user_98765")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertEqual(data["total"], 0)
        self.assertEqual(len(data["events"]), 0)

if __name__ == "__main__":
    unittest.main()
