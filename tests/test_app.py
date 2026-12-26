import io
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import zxingcpp
from PIL import Image

from app import MAX_QR_IMAGE_BYTES, _local_session_secret, app, limiter
from detector import analyze_url
from history_db import (
    get_dashboard_counts,
    get_recent_scans,
    initialize_database,
    save_scan,
    search_scans,
)


class FlaskFeatureTests(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.old_database = app.config["DATABASE"]
        self.old_testing = app.config.get("TESTING", False)
        self.old_virus_total_key = app.config["VIRUSTOTAL_API_KEY"]
        app.config.update(
            TESTING=True,
            DATABASE=os.path.join(self.temp_directory.name, "test-history.sqlite3"),
        )
        self.client = app.test_client()

    def tearDown(self):
        app.config.update(
            DATABASE=self.old_database,
            TESTING=self.old_testing,
            VIRUSTOTAL_API_KEY=self.old_virus_total_key,
        )
        self.temp_directory.cleanup()

    def csrf_token(self, path="/scanner", client=None):
        selected_client = client or self.client
        page = selected_client.get(path).get_data(as_text=True)
        match = re.search(r'name="csrf_token" value="([^"]+)"', page)
        self.assertIsNotNone(match, "POST forms should include a CSRF token.")
        return match.group(1)

    def owner_id(self, client=None):
        selected_client = client or self.client
        selected_client.get("/dashboard")
        with selected_client.session_transaction() as session_data:
            return session_data["visitor_id"]

    def post_with_csrf(self, path, data, client=None, **kwargs):
        form_data = dict(data)
        selected_client = client or self.client
        form_data["csrf_token"] = self.csrf_token(client=selected_client)
        return selected_client.post(path, data=form_data, **kwargs)

    def scan(self, url, client=None, **kwargs):
        return self.post_with_csrf(
            "/analyze", {"url": url}, client=client, **kwargs
        )

    @staticmethod
    def qr_png(text):
        bitmap = zxingcpp.write_barcode_to_image(
            zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode),
            scale=5,
        )
        image = Image.frombuffer(
            "L", bitmap.shape, memoryview(bitmap), "raw", "L", 0, 1
        )
        output = io.BytesIO()
        image.save(output, format="PNG")
        return output.getvalue()

    def test_all_navigation_pages_load(self):
        for path in (
            "/",
            "/dashboard",
            "/home",
            "/scanner",
            "/qr-scanner",
            "/history",
            "/reports",
            "/threat-intelligence",
            "/awareness",
            "/about",
            "/contact",
            "/privacy",
            "/healthz",
        ):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                if path == "/healthz":
                    self.assertEqual(response.json, {"status": "ok"})
                else:
                    self.assertIn(b"appSidebar", response.data)

    def test_root_and_dashboard_use_the_professional_dashboard_template(self):
        root = self.client.get("/")
        dashboard = self.client.get("/dashboard")
        for response in (root, dashboard):
            page = response.get_data(as_text=True)
            self.assertEqual(response.status_code, 200)
            self.assertIn("Security overview", page)
            self.assertIn("TOTAL URLS SCANNED", page)
            self.assertIn("Scan distribution", page)
            self.assertNotIn("Pause before you click.", page)
        self.assertIn(
            "Pause before you click.",
            self.client.get("/home").get_data(as_text=True),
        )

    def test_three_categories_render_without_score_or_progress_bar(self):
        examples = (
            ("https://example.com", "Safe-looking"),
            ("http://example.com", "Suspicious"),
            ("https://trusted.example@attacker.example", "High Risk"),
        )
        for url, category in examples:
            with self.subTest(category=category):
                response = self.scan(url, follow_redirects=True)
                page = response.get_data(as_text=True)
                self.assertEqual(response.status_code, 200)
                self.assertIn(category, page)
                self.assertNotIn("/100", page)
                self.assertNotIn("score-track", page)

    def test_scan_details_explain_characteristics_and_recommendations(self):
        response = self.scan("http://example.com/account", follow_redirects=True)
        page = response.get_data(as_text=True)
        self.assertIn("HTTPS is not used", page)
        self.assertIn("does not encrypt data in transit", page)
        self.assertIn("SUGGESTED NEXT STEPS", page)
        self.assertIn("Copy scan summary", page)

    def test_invalid_input_is_rejected_and_not_saved(self):
        response = self.scan("javascript:alert(1)")
        self.assertEqual(response.status_code, 400)
        page = response.get_data(as_text=True)
        self.assertIn("valid HTTP or HTTPS URL", page)
        self.assertIn('value="javascript:alert(1)"', page)
        self.assertEqual(
            get_dashboard_counts(app.config["DATABASE"], self.owner_id())["total"],
            0,
        )

    def test_post_without_csrf_token_is_rejected(self):
        response = self.client.post("/analyze", data={"url": "https://example.com"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            get_dashboard_counts(app.config["DATABASE"], self.owner_id())["total"],
            0,
        )

    def test_dashboard_uses_actual_counts_for_all_categories(self):
        self.scan("https://example.com")
        self.scan("http://example.com")
        self.scan("https://trusted.example@attacker.example")

        response = self.client.get("/dashboard")
        page = response.get_data(as_text=True)
        counts = get_dashboard_counts(app.config["DATABASE"], self.owner_id())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(counts["total"], 3)
        self.assertEqual(counts["Safe-looking"], 1)
        self.assertEqual(counts["Suspicious"], 1)
        self.assertEqual(counts["High Risk"], 1)
        self.assertIn("Scan distribution", page)
        self.assertIn("Recent scans", page)

    def test_history_search_and_category_filter(self):
        self.scan("https://example.com/safe")
        self.scan("http://example.com/login")
        response = self.client.get("/history?q=login&category=Suspicious")
        page = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("http://example.com/login", page)
        self.assertNotIn("https://example.com/safe", page)

    def test_history_rejects_invalid_filter_and_search_length(self):
        self.assertEqual(
            self.client.get("/history?category=Unknown").status_code, 400
        )
        self.assertEqual(
            self.client.get("/history?q=" + ("a" * 121)).status_code, 400
        )

    def test_history_displays_redacted_url_and_report_action(self):
        self.scan(
            "https://user:password@example.com/path"
            "?access_token=verysecret&campaign=spring#private-fragment"
        )
        page = self.client.get("/history").get_data(as_text=True)
        self.assertIn("access_token=REDACTED", page)
        self.assertIn("campaign=spring", page)
        self.assertNotIn("verysecret", page)
        self.assertNotIn("user:password", page)
        self.assertNotIn("private-fragment", page)
        self.assertIn("PDF", page)

    def test_saved_scan_date_reasons_and_status_are_persisted(self):
        self.scan("http://example.com")
        scans = get_recent_scans(app.config["DATABASE"], self.owner_id())
        self.assertEqual(len(scans), 1)
        self.assertEqual(scans[0]["status"], "Suspicious")
        self.assertIn("HTTPS is not used", scans[0]["reasons"][0])
        self.assertIn("T", scans[0]["scanned_at"])

    def test_scan_detail_and_pdf_report(self):
        response = self.scan("http://example.com", follow_redirects=True)
        self.assertIn("Download PDF report", response.get_data(as_text=True))

        report_response = self.client.get("/report/1")
        self.assertEqual(report_response.status_code, 200)
        self.assertEqual(report_response.mimetype, "application/pdf")
        self.assertTrue(report_response.data.startswith(b"%PDF-"))
        self.assertEqual(self.client.get("/scan/1").status_code, 200)
        self.assertEqual(self.client.get("/scan/999").status_code, 404)

    def test_pdf_report_handles_markup_in_url_text(self):
        self.scan("https://example.com/?q=<script>")
        response = self.client.get("/report/1")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data.startswith(b"%PDF-"))

    def test_history_escapes_url_content(self):
        self.scan("https://example.com/<script>")
        page = self.client.get("/history").get_data(as_text=True)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>", page)

    def test_clear_history_requires_valid_confirmation_and_csrf(self):
        self.scan("https://example.com")
        token = self.csrf_token("/history")
        rejected = self.client.post(
            "/history/delete",
            data={"csrf_token": token, "confirm": "no"},
        )
        self.assertEqual(rejected.status_code, 400)

        deleted = self.client.post(
            "/history/delete",
            data={"csrf_token": token, "confirm": "delete_all"},
            follow_redirects=True,
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertIn("history was cleared", deleted.get_data(as_text=True).lower())
        self.assertEqual(
            get_dashboard_counts(app.config["DATABASE"], self.owner_id())["total"],
            0,
        )

    def test_qr_upload_decodes_and_analyzes_url_without_visiting_it(self):
        qr_file = io.BytesIO(self.qr_png("https://example.com"))
        response = self.post_with_csrf(
            "/qr-scan",
            {"qr_image": (qr_file, "sample.png")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        page = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Safe-looking", page)
        self.assertIn("QR code decoded and analyzed locally", page)
        self.assertEqual(
            get_dashboard_counts(app.config["DATABASE"], self.owner_id())["total"],
            1,
        )

    def test_qr_upload_rejects_wrong_extension_and_invalid_image(self):
        response = self.post_with_csrf(
            "/qr-scan",
            {"qr_image": (io.BytesIO(b"not an image"), "payload.exe")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("PNG, JPG, JPEG, or WEBP", response.get_data(as_text=True))

    def test_qr_upload_rejects_mismatched_image_type_and_oversized_files(self):
        mismatched = self.post_with_csrf(
            "/qr-scan",
            {"qr_image": (io.BytesIO(self.qr_png("https://example.com")), "image.jpg")},
            content_type="multipart/form-data",
        )
        self.assertEqual(mismatched.status_code, 400)
        self.assertIn("does not match", mismatched.get_data(as_text=True))

        oversized = self.post_with_csrf(
            "/qr-scan",
            {
                "qr_image": (
                    io.BytesIO(b"x" * (MAX_QR_IMAGE_BYTES + 1)),
                    "large.png",
                )
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(oversized.status_code, 400)
        self.assertIn("4 MB or smaller", oversized.get_data(as_text=True))

    def test_qr_upload_rejects_non_url_qr_content(self):
        response = self.post_with_csrf(
            "/qr-scan",
            {"qr_image": (io.BytesIO(self.qr_png("just some text")), "text.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            get_dashboard_counts(app.config["DATABASE"], self.owner_id())["total"],
            0,
        )

    def test_scanner_includes_csrf_qr_upload_and_clear_controls(self):
        page = self.client.get("/scanner").get_data(as_text=True)
        self.assertIn('name="csrf_token"', page)
        self.assertIn('action="/qr-scan"', page)
        self.assertIn("data-clearable", page)

    def test_awareness_and_theme_assets_load(self):
        page = self.client.get("/awareness").get_data(as_text=True)
        self.assertIn("Protect passwords and sign-in codes", page)
        script = self.client.get("/static/app.js")
        stylesheet = self.client.get("/static/style.css")
        self.assertIn(b"localStorage.setItem", script.get_data())
        self.assertIn(b"data-theme", stylesheet.get_data())
        script.close()
        stylesheet.close()

    def test_dashboard_and_records_are_private_to_each_browser_session(self):
        response = self.scan(
            "https://example.com/private-owner-one", follow_redirects=False
        )
        scan_id = int(response.headers["Location"].rsplit("/", 1)[1])
        other_client = app.test_client()
        other_client.get("/dashboard")

        self.assertNotEqual(self.owner_id(), self.owner_id(other_client))
        self.assertEqual(
            get_dashboard_counts(
                app.config["DATABASE"], self.owner_id(other_client)
            )["total"],
            0,
        )
        self.assertEqual(other_client.get("/scan/{}".format(scan_id)).status_code, 404)
        self.assertEqual(
            other_client.get("/report/{}".format(scan_id)).status_code, 404
        )
        self.assertNotIn(
            "private-owner-one",
            other_client.get("/history").get_data(as_text=True),
        )

    def test_individual_deletion_only_affects_current_browser(self):
        response = self.scan(
            "https://example.com/private-owner-one", follow_redirects=False
        )
        scan_id = int(response.headers["Location"].rsplit("/", 1)[1])
        other_client = app.test_client()
        self.scan("https://example.com/private-owner-two", client=other_client)
        deletion = self.post_with_csrf(
            "/scan/{}/delete".format(scan_id),
            {},
            follow_redirects=True,
        )
        self.assertEqual(deletion.status_code, 200)
        self.assertEqual(
            get_dashboard_counts(app.config["DATABASE"], self.owner_id())["total"],
            0,
        )
        self.assertEqual(
            get_dashboard_counts(
                app.config["DATABASE"], self.owner_id(other_client)
            )["total"],
            1,
        )

    def test_history_date_filter_and_pagination(self):
        owner_id = self.owner_id()
        database_path = app.config["DATABASE"]
        for index in range(27):
            save_scan(
                database_path,
                analyze_url("https://example.com/item-{}".format(index)),
                owner_id,
            )
        rows, total = search_scans(
            database_path,
            owner_id,
            scanned_on=get_recent_scans(database_path, owner_id)[0][
                "scanned_at"
            ][:10],
            page=1,
            page_size=25,
        )
        self.assertEqual(total, 27)
        self.assertEqual(len(rows), 25)
        second_page, second_total = search_scans(
            database_path, owner_id, page=2, page_size=25
        )
        self.assertEqual(second_total, 27)
        self.assertEqual(len(second_page), 2)
        page = self.client.get("/history?page=2").get_data(as_text=True)
        self.assertIn("Page 2 of 2", page)
        self.assertEqual(self.client.get("/history?date=not-a-date").status_code, 400)

    def test_legacy_rows_are_not_visible_after_owner_migration(self):
        legacy_path = os.path.join(self.temp_directory.name, "legacy.sqlite3")
        connection = sqlite3.connect(legacy_path)
        with connection:
            connection.execute(
                """
                CREATE TABLE scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    scanned_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                INSERT INTO scans (url, status, reasons_json, scanned_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    "https://legacy.example",
                    "Safe-looking",
                    '["legacy"]',
                    "2026-01-01T10:00:00+00:00",
                ),
            )
        connection.close()
        initialize_database(legacy_path)
        self.assertEqual(
            get_dashboard_counts(legacy_path, self.owner_id())["total"],
            0,
        )
        connection = sqlite3.connect(legacy_path)
        with connection:
            row = connection.execute(
                "SELECT owner_id FROM scans WHERE id = 1"
            ).fetchone()
        connection.close()
        self.assertEqual(row[0], "legacy")

    def test_security_headers_and_production_error_are_safe(self):
        response = self.client.get("/dashboard")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])

        environment = os.environ.copy()
        for key in (
            "FLASK_SECRET_KEY",
            "DATABASE_PATH",
            "TRUSTED_HOSTS",
            "RATELIMIT_STORAGE_URI",
        ):
            environment.pop(key, None)
        environment["APP_ENV"] = "production"
        process = subprocess.run(
            [sys.executable, "-c", "import app"],
            cwd=os.path.dirname(os.path.dirname(__file__)),
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(process.returncode, 0)
        self.assertIn("Production configuration is incomplete", process.stderr)

    def test_local_session_secret_is_stable_across_restarts(self):
        private_instance = os.path.join(self.temp_directory.name, "private-instance")
        first_secret = _local_session_secret(private_instance)
        second_secret = _local_session_secret(private_instance)
        self.assertEqual(len(first_secret), 64)
        self.assertEqual(first_secret, second_secret)

    def test_rate_limit_returns_a_clear_429_response(self):
        limiter.reset()
        try:
            response = None
            for _ in range(16):
                response = self.scan("invalid url")
            self.assertEqual(response.status_code, 429)
            self.assertIn(
                "Too many requests",
                response.get_data(as_text=True),
            )
        finally:
            limiter.reset()

    def test_external_lookup_requires_consent_and_uses_server_side_key(self):
        response = self.scan(
            "https://example.com/lookup-test", follow_redirects=False
        )
        scan_id = int(response.headers["Location"].rsplit("/", 1)[1])
        app.config["VIRUSTOTAL_API_KEY"] = "unit-test-api-key"
        no_consent = self.post_with_csrf(
            "/threat-intelligence/check/{}".format(scan_id), {}
        )
        self.assertEqual(no_consent.status_code, 400)

        provider_response = Mock()
        provider_response.status_code = 200
        provider_response.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 1,
                        "suspicious": 2,
                        "harmless": 10,
                        "undetected": 7,
                    }
                }
            }
        }
        with patch("app.requests.get", return_value=provider_response) as lookup:
            result = self.post_with_csrf(
                "/threat-intelligence/check/{}".format(scan_id),
                {"external_consent": "yes"},
                follow_redirects=True,
            )
        self.assertEqual(result.status_code, 200)
        self.assertIn("1 malicious and 2 suspicious", result.get_data(as_text=True))
        self.assertEqual(lookup.call_args.kwargs["headers"]["x-apikey"], "unit-test-api-key")
        self.assertFalse(lookup.call_args.kwargs["allow_redirects"])

    def test_unconfigured_external_lookup_does_not_send_url(self):
        response = self.scan(
            "https://example.com/no-external", follow_redirects=False
        )
        scan_id = int(response.headers["Location"].rsplit("/", 1)[1])
        with patch("app.requests.get") as lookup:
            result = self.post_with_csrf(
                "/threat-intelligence/check/{}".format(scan_id),
                {"external_consent": "yes"},
                follow_redirects=True,
            )
        self.assertIn("not configured", result.get_data(as_text=True))
        lookup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
