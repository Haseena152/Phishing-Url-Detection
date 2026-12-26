"""SQLite helpers for private, anonymous browser-scoped scan history."""

import json
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import date, datetime, timedelta
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


RESULT_CATEGORIES = ("Safe-looking", "Suspicious", "High Risk")
DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 100
SENSITIVE_PARAMETER_MARKERS = (
    "token",
    "secret",
    "password",
    "passwd",
    "authorization",
    "auth",
    "apikey",
    "accesskey",
    "clientkey",
    "privatekey",
    "session",
    "credential",
    "signature",
    "state",
    "nonce",
    "jwt",
    "ticket",
    "bearer",
    "samlresponse",
    "otp",
    "email",
    "phone",
    "mobile",
    "username",
    "userid",
    "account",
)


def redact_url_for_storage(url):
    """Redact likely secret query values and omit user information and fragments."""
    parsed = urlsplit(url)
    safe_netloc = parsed.netloc.rsplit("@", 1)[-1]
    safe_query = []

    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        normalized_name = re.sub(r"[^a-z0-9]", "", name.casefold())
        sensitive = normalized_name in {"code", "key", "pin", "pwd", "pass"} or any(
            marker in normalized_name for marker in SENSITIVE_PARAMETER_MARKERS
        )
        safe_query.append((name, "REDACTED" if sensitive else value))

    return urlunsplit(
        (parsed.scheme, safe_netloc, parsed.path, urlencode(safe_query), "")
    )


def _validate_owner_id(owner_id):
    if not isinstance(owner_id, str) or not 24 <= len(owner_id) <= 128:
        raise ValueError("A valid private browser identity is required.")
    return owner_id


def _connect(database_path):
    """Open the configured database with a bounded wait for concurrent writes."""
    directory = os.path.dirname(os.path.abspath(database_path))
    os.makedirs(directory, exist_ok=True)
    connection = sqlite3.connect(database_path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 10000")
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def _database_connection(database_path):
    connection = _connect(database_path)
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def initialize_database(database_path):
    """Create the history table and migrate legacy rows without exposing them."""
    with _database_connection(database_path) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                status TEXT NOT NULL CHECK (
                    status IN ('Safe-looking', 'Suspicious', 'High Risk')
                ),
                reasons_json TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                owner_id TEXT NOT NULL DEFAULT 'legacy'
            )
            """
        )
        columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(scans)")
        }
        if "owner_id" not in columns:
            connection.execute(
                "ALTER TABLE scans ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'legacy'"
            )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_owner_id_id "
            "ON scans(owner_id, id DESC)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_owner_date "
            "ON scans(owner_id, scanned_at)"
        )


def save_scan(database_path, result, owner_id):
    """Validate a detector result and save it for one anonymous browser."""
    owner_id = _validate_owner_id(owner_id)
    url = result.get("url")
    status = result.get("status")
    reasons = result.get("reasons")
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise ValueError("A valid analyzed URL is required for scan history.")
    if status not in RESULT_CATEGORIES:
        raise ValueError("The scan result category is invalid.")
    if not isinstance(reasons, list) or any(
        not isinstance(reason, str) for reason in reasons
    ):
        raise ValueError("Scan reasons must be a list of text descriptions.")

    initialize_database(database_path)
    scanned_at = datetime.now().astimezone().isoformat(timespec="seconds")
    with _database_connection(database_path) as connection:
        cursor = connection.execute(
            """
            INSERT INTO scans (url, status, reasons_json, scanned_at, owner_id)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                redact_url_for_storage(url),
                status,
                json.dumps(reasons),
                scanned_at,
                owner_id,
            ),
        )
        return cursor.lastrowid


def search_scans(
    database_path,
    owner_id,
    query="",
    category="",
    scanned_on="",
    page=1,
    page_size=DEFAULT_PAGE_SIZE,
):
    """Search one browser's scans with validated filters and pagination."""
    owner_id = _validate_owner_id(owner_id)
    if not isinstance(query, str) or len(query) > 120:
        raise ValueError("Search text must be 120 characters or fewer.")
    if category not in ("",) + RESULT_CATEGORIES:
        raise ValueError("Choose a valid result category.")
    if scanned_on:
        try:
            date.fromisoformat(scanned_on)
        except (TypeError, ValueError) as error:
            raise ValueError("Choose a valid scan date.") from error
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", scanned_on):
            raise ValueError("Choose a valid scan date.")
    if not isinstance(page, int) or page < 1:
        raise ValueError("Page number must be a positive integer.")
    if not isinstance(page_size, int) or not 1 <= page_size <= MAX_PAGE_SIZE:
        raise ValueError("Page size is outside the permitted range.")

    initialize_database(database_path)
    conditions = ["owner_id = ?"]
    parameters = [owner_id]
    if query:
        escaped_query = query.replace("!", "!!").replace("%", "!%").replace("_", "!_")
        conditions.append("url LIKE ? ESCAPE '!'")
        parameters.append("%{}%".format(escaped_query))
    if category:
        conditions.append("status = ?")
        parameters.append(category)
    if scanned_on:
        conditions.append("substr(scanned_at, 1, 10) = ?")
        parameters.append(scanned_on)

    where_clause = " AND ".join(conditions)
    with _database_connection(database_path) as connection:
        total = connection.execute(
            "SELECT COUNT(*) FROM scans WHERE {}".format(where_clause),
            parameters,
        ).fetchone()[0]
        rows = connection.execute(
            """
            SELECT id, url, status, reasons_json, scanned_at
            FROM scans
            WHERE {}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """.format(where_clause),
            parameters + [page_size, (page - 1) * page_size],
        ).fetchall()
    return [_row_to_scan(row) for row in rows], total


def delete_scan(database_path, scan_id, owner_id):
    """Delete one scan only when it belongs to the requesting browser."""
    owner_id = _validate_owner_id(owner_id)
    if not isinstance(scan_id, int) or scan_id < 1:
        return False
    initialize_database(database_path)
    with _database_connection(database_path) as connection:
        cursor = connection.execute(
            "DELETE FROM scans WHERE id = ? AND owner_id = ?",
            (scan_id, owner_id),
        )
        return cursor.rowcount == 1


def delete_all_scans(database_path, owner_id):
    """Delete only the requesting browser's records."""
    owner_id = _validate_owner_id(owner_id)
    initialize_database(database_path)
    with _database_connection(database_path) as connection:
        cursor = connection.execute("DELETE FROM scans WHERE owner_id = ?", (owner_id,))
        return cursor.rowcount


def _row_to_scan(row):
    scan = dict(row)
    scan["reasons"] = json.loads(scan.pop("reasons_json"))
    return scan


def get_recent_scans(database_path, owner_id, limit=6):
    """Return one browser's most recent saved scans."""
    owner_id = _validate_owner_id(owner_id)
    if not isinstance(limit, int) or not 1 <= limit <= MAX_PAGE_SIZE:
        raise ValueError("The scan history limit is outside the permitted range.")
    initialize_database(database_path)
    with _database_connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT id, url, status, reasons_json, scanned_at
            FROM scans
            WHERE owner_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (owner_id, limit),
        ).fetchall()
    return [_row_to_scan(row) for row in rows]


def get_dashboard_counts(database_path, owner_id):
    """Return real category counts for one anonymous browser."""
    owner_id = _validate_owner_id(owner_id)
    initialize_database(database_path)
    counts = {category: 0 for category in RESULT_CATEGORIES}
    with _database_connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT status, COUNT(*) AS count
            FROM scans
            WHERE owner_id = ?
            GROUP BY status
            """,
            (owner_id,),
        ).fetchall()

    for row in rows:
        counts[row["status"]] = row["count"]
    counts["total"] = sum(counts.values())
    return counts


def get_daily_scan_counts(database_path, owner_id, days=7):
    """Return one row per day (including zero days) for an activity chart."""
    owner_id = _validate_owner_id(owner_id)
    if not isinstance(days, int) or not 1 <= days <= 31:
        raise ValueError("Activity chart period must be between 1 and 31 days.")
    initialize_database(database_path)
    today = datetime.now().astimezone().date()
    first_day = today - timedelta(days=days - 1)
    with _database_connection(database_path) as connection:
        rows = connection.execute(
            """
            SELECT substr(scanned_at, 1, 10) AS scan_day, COUNT(*) AS count
            FROM scans
            WHERE owner_id = ? AND substr(scanned_at, 1, 10) >= ?
            GROUP BY scan_day
            """,
            (owner_id, first_day.isoformat()),
        ).fetchall()
    counts_by_day = {row["scan_day"]: row["count"] for row in rows}
    return [
        {
            "date": (first_day + timedelta(days=offset)).isoformat(),
            "label": (first_day + timedelta(days=offset)).strftime("%a"),
            "count": counts_by_day.get(
                (first_day + timedelta(days=offset)).isoformat(), 0
            ),
        }
        for offset in range(days)
    ]


def get_scan(database_path, scan_id, owner_id):
    """Find a scan only if it belongs to the requesting browser."""
    owner_id = _validate_owner_id(owner_id)
    if not isinstance(scan_id, int) or scan_id < 1:
        return None

    initialize_database(database_path)
    with _database_connection(database_path) as connection:
        row = connection.execute(
            """
            SELECT id, url, status, reasons_json, scanned_at
            FROM scans
            WHERE id = ? AND owner_id = ?
            """,
            (scan_id, owner_id),
        ).fetchone()
    return _row_to_scan(row) if row is not None else None
