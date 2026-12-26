"""Flask web interface for the local phishing URL analyzer."""

import base64
import io
import logging
import os
import secrets
from datetime import timedelta
from xml.sax.saxutils import escape

import zxingcpp
import requests
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    send_file,
    url_for,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect
from PIL import Image, UnidentifiedImageError
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from werkzeug.exceptions import InternalServerError, RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix

from detector import analyze_url
from history_db import (
    RESULT_CATEGORIES,
    delete_scan,
    delete_all_scans,
    get_daily_scan_counts,
    get_dashboard_counts,
    get_recent_scans,
    get_scan,
    save_scan,
    search_scans,
)


MAX_QR_IMAGE_BYTES = 4 * 1024 * 1024
MAX_QR_IMAGE_PIXELS = 20_000_000
HISTORY_PAGE_SIZE = 25
ALLOWED_IMAGE_EXTENSIONS = {
    ".jpg": "JPEG",
    ".jpeg": "JPEG",
    ".png": "PNG",
    ".webp": "WEBP",
}

load_dotenv()
APP_ENV = os.environ.get("APP_ENV", "development").strip().lower()
IS_PRODUCTION = APP_ENV == "production"
secret_key = os.environ.get("FLASK_SECRET_KEY")
database_path = os.environ.get("DATABASE_PATH")
trusted_hosts = [
    host.strip()
    for host in os.environ.get("TRUSTED_HOSTS", "").split(",")
    if host.strip()
]
rate_limit_storage_uri = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")


def _local_session_secret(instance_path):
    """Keep local anonymous histories usable across development-server restarts."""
    os.makedirs(instance_path, exist_ok=True)
    secret_path = os.path.join(instance_path, ".flask_secret_key")
    try:
        with open(secret_path, "x", encoding="ascii") as secret_file:
            secret_file.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    with open(secret_path, "r", encoding="ascii") as secret_file:
        local_secret = secret_file.read().strip()
    if len(local_secret) < 64:
        raise RuntimeError(
            "The local session secret is invalid; remove the private secret file "
            "and restart the development server."
        )
    return local_secret


if IS_PRODUCTION:
    missing_settings = [
        name
        for name, value in (
            (
                "FLASK_SECRET_KEY (at least 32 characters)",
                secret_key if secret_key and len(secret_key) >= 32 else "",
            ),
            ("DATABASE_PATH", database_path),
            ("TRUSTED_HOSTS", trusted_hosts),
        )
        if not value
    ]
    if rate_limit_storage_uri == "memory://":
        missing_settings.append("RATELIMIT_STORAGE_URI (shared Redis storage)")
    if missing_settings:
        raise RuntimeError(
            "Production configuration is incomplete: "
            + ", ".join(missing_settings)
        )

app = Flask(__name__)
app.config.update(
    APP_ENV=APP_ENV,
    SECRET_KEY=secret_key or _local_session_secret(app.instance_path),
    SESSION_COOKIE_NAME="phishing_url_platform_session",
    MAX_CONTENT_LENGTH=MAX_QR_IMAGE_BYTES + 128 * 1024,
    DATABASE=database_path
    or os.path.join(app.instance_path, "scan_history.sqlite3"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=IS_PRODUCTION,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    SESSION_REFRESH_EACH_REQUEST=False,
    WTF_CSRF_SSL_STRICT=IS_PRODUCTION,
    TRUSTED_HOSTS=trusted_hosts or None,
    RATELIMIT_STORAGE_URI=rate_limit_storage_uri,
    RATELIMIT_HEADERS_ENABLED=True,
    CONTACT_EMAIL=os.environ.get("CONTACT_EMAIL", "").strip(),
    VIRUSTOTAL_API_KEY=os.environ.get("VIRUSTOTAL_API_KEY", "").strip(),
)
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)

proxy_hops = os.environ.get("TRUSTED_PROXY_HOPS", "")
if proxy_hops:
    try:
        trusted_proxy_count = int(proxy_hops)
    except ValueError as error:
        raise RuntimeError("TRUSTED_PROXY_HOPS must be a positive integer.") from error
    if trusted_proxy_count < 1:
        raise RuntimeError("TRUSTED_PROXY_HOPS must be a positive integer.")
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=trusted_proxy_count,
        x_proto=trusted_proxy_count,
        x_host=trusted_proxy_count,
    )

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["300 per hour"],
    storage_uri=rate_limit_storage_uri,
)
CSRFProtect(app)


@app.before_request
def ensure_private_browser_identity():
    if request.endpoint == "static":
        return
    owner_id = session.get("visitor_id")
    if not isinstance(owner_id, str) or not 24 <= len(owner_id) <= 128:
        owner_id = secrets.token_urlsafe(32)
        session["visitor_id"] = owner_id
    session.permanent = True
    g.owner_id = owner_id


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=()",
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; base-uri 'self'; frame-ancestors 'none'; "
        "form-action 'self'; object-src 'none'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'",
    )
    if app.config["SESSION_COOKIE_SECURE"]:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000"
        )
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    return response


def explain_characteristic(reason):
    """Add beginner-friendly context to a detector reason."""
    if reason.startswith("HTTPS is not used"):
        return (
            "The connection uses HTTP, which does not encrypt data in transit. "
            "HTTPS is useful, but HTTPS alone does not prove a site is legitimate."
        )
    if reason.startswith("URL contains suspicious keyword(s):"):
        keywords = reason.split(":", 1)[1].strip().rstrip(".")
        return (
            "Words such as {} can appear on legitimate sites too. Treat them as "
            "a prompt to verify the destination, not proof of phishing.".format(keywords)
        )
    if reason.startswith("The URL is unusually long"):
        return (
            "Long addresses can make the real destination harder to inspect. "
            "Some legitimate links are long as well."
        )
    if reason.startswith("The @ symbol"):
        return (
            "Text before @ in a URL can look like a trusted host even though the "
            "actual host follows it. Inspect the hostname carefully."
        )
    if reason.startswith("The host is an IP address"):
        return (
            "The address uses a numeric network host instead of a typical domain. "
            "This can be legitimate, but should be checked independently."
        )
    if reason.startswith("The domain contains a punycode label"):
        return (
            "Punycode can encode international characters in domain names. Some "
            "characters can resemble others, so compare the spelling with the "
            "organization's known domain."
        )
    if reason.startswith("The domain name contains multiple hyphens"):
        return (
            "Multiple hyphens can make a domain look-alike harder to read. "
            "Compare the spelling with the organization's known domain."
        )
    if reason.startswith("The hostname has several nested subdomain levels"):
        return (
            "A hostname can place misleading words in subdomains. Read the host "
            "from right to left and identify the actual registered domain."
        )
    return (
        "This basic rule did not find the listed warning sign. It cannot establish "
        "that a URL or website is safe."
    )


def recommendations_for(scan):
    """Return practical next steps without treating the category as a guarantee."""
    if scan["status"] == "High Risk":
        return [
            "Do not open the link or enter a password, payment detail, or sign-in code.",
            "Reach the organization using its known website or a trusted contact method.",
            "If this arrived in a message, report or delete it using your normal process.",
        ]
    if scan["status"] == "Suspicious":
        return [
            "Pause and inspect the hostname carefully before taking action.",
            "Navigate to the service independently instead of using the message link.",
            "Do not provide credentials unless you have independently verified the site.",
        ]
    return [
        "No obvious warning signs were found by these basic checks; this is not a safety guarantee.",
        "Verify the spelling and destination independently before entering sensitive information.",
    ]


def build_pdf_report(scan, details):
    """Create a professional report in memory without visiting the analyzed URL."""
    output = io.BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=letter,
        rightMargin=0.7 * inch,
        leftMargin=0.7 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title="Phishing URL scan report",
        author="Phishing URL Detection System",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#12304a"),
        spaceAfter=8,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#58718a"),
        spaceAfter=16,
    )
    section_style = ParagraphStyle(
        "ReportSection",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#12304a"),
        spaceBefore=15,
        spaceAfter=7,
    )
    body_style = ParagraphStyle(
        "ReportBody",
        parent=styles["BodyText"],
        leading=15,
        splitLongWords=1,
        textColor=colors.HexColor("#263b50"),
    )
    reason_style = ParagraphStyle(
        "ReportReason",
        parent=body_style,
        leftIndent=12,
        spaceAfter=5,
    )

    metadata = Table(
        [
            [
                Paragraph("<b>Classification</b><br/>{}".format(escape(scan["status"])), body_style),
                Paragraph("<b>Scanned</b><br/>{}".format(escape(scan["scanned_at"])), body_style),
            ],
            [
                Paragraph("<b>Report ID</b><br/>{}".format(scan["id"]), body_style),
                Paragraph("<b>Analysis type</b><br/>Local rule-based checks", body_style),
            ],
        ],
        colWidths=[3.35 * inch, 3.35 * inch],
    )
    metadata.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#eef4fa")),
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#d4e0eb")),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d4e0eb")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ]
        )
    )

    story = [
        Paragraph("Phishing URL Detection System", title_style),
        Paragraph("URL analysis report · generated locally", subtitle_style),
        metadata,
        Paragraph("Analyzed URL", section_style),
        Paragraph(escape(scan["url"]), body_style),
        Paragraph(
            "Sensitive-looking query values, URL user information, and fragments "
            "are redacted or omitted in saved history and reports.",
            styles["Italic"],
        ),
        HRFlowable(
            width="100%",
            thickness=0.7,
            color=colors.HexColor("#b7c8d8"),
            spaceBefore=12,
        ),
        Paragraph("Detected characteristics", section_style),
    ]

    for detail in details:
        story.append(Paragraph("• {}".format(escape(detail["reason"])), reason_style))
        story.append(Paragraph(escape(detail["explanation"]), reason_style))

    story.append(Paragraph("Recommended next steps", section_style))
    for recommendation in recommendations_for(scan):
        story.append(Paragraph("• {}".format(escape(recommendation)), reason_style))

    story.extend(
        [
            Spacer(1, 12),
            HRFlowable(width="100%", thickness=0.7, color=colors.HexColor("#d4e0eb")),
            Spacer(1, 8),
            Paragraph(
                "<b>Important:</b> These educational rules can produce false "
                "positives and false negatives. “Safe-looking” is not a safety "
                "guarantee. This report does not include website reputation or "
                "live threat-intelligence checks.",
                body_style,
            ),
        ]
    )
    document.build(story)
    output.seek(0)
    return output


def _render_scanner(error=None, status=200, submitted_url="", qr_page=False):
    return (
        render_template(
            "qr_scanner.html" if qr_page else "index.html",
            active_page="qr" if qr_page else "scanner",
            error=error,
            submitted_url=submitted_url,
        ),
        status,
    )


def _decode_qr_upload(upload):
    """Decode a QR image in memory. No uploaded file is saved or executed."""
    if upload is None or not upload.filename:
        raise ValueError("Choose a QR image to upload.")

    extension = os.path.splitext(upload.filename)[1].lower()
    expected_format = ALLOWED_IMAGE_EXTENSIONS.get(extension)
    if expected_format is None:
        raise ValueError("Upload a PNG, JPG, JPEG, or WEBP image.")

    image_bytes = upload.stream.read(MAX_QR_IMAGE_BYTES + 1)
    if not image_bytes:
        raise ValueError("The uploaded image is empty.")
    if len(image_bytes) > MAX_QR_IMAGE_BYTES:
        raise ValueError("QR images must be 4 MB or smaller.")

    try:
        with Image.open(io.BytesIO(image_bytes)) as image:
            if image.format != expected_format:
                raise ValueError("The file extension does not match the image type.")
            if image.width * image.height > MAX_QR_IMAGE_PIXELS:
                raise ValueError("The QR image dimensions are too large to process.")
            image.verify()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as error:
        raise ValueError("The uploaded file is not a valid supported image.") from error

    try:
        with Image.open(io.BytesIO(image_bytes)) as image:
            barcodes = zxingcpp.read_barcodes(
                image,
                formats=zxingcpp.BarcodeFormat.QRCode,
            )
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as error:
        raise ValueError("The QR image could not be read.") from error

    decoded_text = next((barcode.text for barcode in barcodes if barcode.text), "")
    if not decoded_text:
        raise ValueError("No readable QR code was found in the image.")
    return decoded_text


@app.get("/")
@app.get("/dashboard")
def dashboard():
    database_path = app.config["DATABASE"]
    owner_id = g.owner_id
    counts = get_dashboard_counts(database_path, owner_id)
    total = counts["total"]
    safe_end = 360 * counts["Safe-looking"] / total if total else 0
    suspicious_end = (
        safe_end + 360 * counts["Suspicious"] / total if total else 0
    )
    chart = {
        "safe_end": round(safe_end, 2),
        "suspicious_end": round(suspicious_end, 2),
        "empty": total == 0,
    }
    activity = get_daily_scan_counts(database_path, owner_id)
    max_activity = max((item["count"] for item in activity), default=0)
    for item in activity:
        item["height"] = (
            max(8, round(item["count"] * 100 / max_activity))
            if max_activity
            else 0
        )
    return render_template(
        "dashboard.html",
        active_page="dashboard",
        counts=counts,
        chart=chart,
        activity=activity,
        scans=get_recent_scans(database_path, owner_id, limit=6),
    )


@app.get("/home")
def home():
    return render_template("home.html", active_page="home")


@app.get("/scanner")
def scanner():
    return render_template(
        "index.html", active_page="scanner", submitted_url=""
    )


@app.get("/qr-scanner")
def qr_scanner():
    return render_template("qr_scanner.html", active_page="qr")


@app.post("/analyze")
@limiter.limit("15 per minute")
def analyze():
    submitted_url = request.form.get("url", "")
    try:
        result = analyze_url(submitted_url)
    except ValueError as error:
        return _render_scanner(str(error), 400, submitted_url)

    scan_id = save_scan(app.config["DATABASE"], result, g.owner_id)
    return redirect(url_for("scan_detail", scan_id=scan_id))


@app.post("/qr-scan")
@limiter.limit("5 per minute")
def scan_qr_image():
    try:
        extracted_url = _decode_qr_upload(request.files.get("qr_image"))
        result = analyze_url(extracted_url)
    except ValueError as error:
        return _render_scanner(str(error), 400, qr_page=True)

    scan_id = save_scan(app.config["DATABASE"], result, g.owner_id)
    flash(
        "QR code decoded and analyzed locally. The image was not retained.",
        "success",
    )
    return redirect(url_for("scan_detail", scan_id=scan_id))


@app.get("/scan/<int:scan_id>")
def scan_detail(scan_id):
    scan = get_scan(app.config["DATABASE"], scan_id, g.owner_id)
    if scan is None:
        abort(404)

    details = [
        {"reason": reason, "explanation": explain_characteristic(reason)}
        for reason in scan["reasons"]
    ]
    return render_template(
        "result.html",
        active_page="scanner",
        scan=scan,
        details=details,
        recommendations=recommendations_for(scan),
        threat_intelligence_configured=bool(app.config["VIRUSTOTAL_API_KEY"]),
    )


@app.post("/scan/<int:scan_id>/delete")
def delete_scan_record(scan_id):
    if not delete_scan(app.config["DATABASE"], scan_id, g.owner_id):
        abort(404)
    flash("The scan record was deleted.", "success")
    return redirect(url_for("history"))


@app.get("/history")
def history():
    query = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()
    scanned_on = request.args.get("date", "").strip()
    raw_page = request.args.get("page", "1")
    scans = []
    total = 0
    page_number = 1
    error = None
    status_code = 200
    try:
        page_number = int(raw_page)
        scans, total = search_scans(
            app.config["DATABASE"],
            g.owner_id,
            query=query,
            category=category,
            scanned_on=scanned_on,
            page=page_number,
            page_size=HISTORY_PAGE_SIZE,
        )
    except (ValueError, TypeError) as validation_error:
        error = str(validation_error) or "Choose a valid page number."
        status_code = 400

    page_count = max(1, (total + HISTORY_PAGE_SIZE - 1) // HISTORY_PAGE_SIZE)
    return (
        render_template(
            "history.html",
            active_page="history",
            scans=scans,
            query=query,
            category=category if category in ("",) + RESULT_CATEGORIES else "",
            scanned_on=scanned_on,
            categories=RESULT_CATEGORIES,
            error=error,
            page=page_number,
            page_count=page_count,
            total=total,
        ),
        status_code,
    )


@app.post("/history/delete")
def clear_history():
    if request.form.get("confirm") != "delete_all":
        abort(400)
    deleted_count = delete_all_scans(app.config["DATABASE"], g.owner_id)
    flash(
        "Your scan history was cleared ({} records removed).".format(deleted_count),
        "success",
    )
    return redirect(url_for("history"))


@app.get("/reports")
def reports():
    raw_page = request.args.get("page", "1")
    try:
        page = int(raw_page)
        scans, total = search_scans(
            app.config["DATABASE"],
            g.owner_id,
            page=page,
            page_size=HISTORY_PAGE_SIZE,
        )
    except (ValueError, TypeError):
        abort(400, description="Choose a valid reports page.")
    page_count = max(1, (total + HISTORY_PAGE_SIZE - 1) // HISTORY_PAGE_SIZE)
    return render_template(
        "reports.html",
        active_page="reports",
        scans=scans,
        total=total,
        page=page,
        page_count=page_count,
    )


@app.get("/report/<int:scan_id>")
def download_report(scan_id):
    scan = get_scan(app.config["DATABASE"], scan_id, g.owner_id)
    if scan is None:
        abort(404)

    details = [
        {"reason": reason, "explanation": explain_characteristic(reason)}
        for reason in scan["reasons"]
    ]
    return send_file(
        build_pdf_report(scan, details),
        mimetype="application/pdf",
        as_attachment=True,
        download_name="phishing-url-scan-{}.pdf".format(scan_id),
    )


@app.get("/threat-intelligence")
def threat_intelligence():
    return render_template(
        "threat_intelligence.html",
        active_page="threat",
        configured=bool(app.config["VIRUSTOTAL_API_KEY"]),
    )


@app.post("/threat-intelligence/check/<int:scan_id>")
@limiter.limit("3 per minute")
def check_threat_intelligence(scan_id):
    if request.form.get("external_consent") != "yes":
        abort(400, description="Consent is required before external lookup.")
    scan = get_scan(app.config["DATABASE"], scan_id, g.owner_id)
    if scan is None:
        abort(404)
    api_key = app.config["VIRUSTOTAL_API_KEY"]
    if not api_key:
        flash(
            "VirusTotal lookup is not configured. No URL was sent externally.",
            "error",
        )
        return redirect(url_for("scan_detail", scan_id=scan_id))

    encoded_url = base64.urlsafe_b64encode(scan["url"].encode("utf-8"))
    url_identifier = encoded_url.decode("ascii").rstrip("=")
    try:
        response = requests.get(
            "https://www.virustotal.com/api/v3/urls/{}".format(url_identifier),
            headers={"x-apikey": api_key, "Accept": "application/json"},
            timeout=(3, 8),
            allow_redirects=False,
        )
    except requests.RequestException:
        app.logger.warning("VirusTotal request failed for a consented scan.")
        flash(
            "VirusTotal could not be reached. The local scan is still available.",
            "error",
        )
        return redirect(url_for("scan_detail", scan_id=scan_id))

    if response.status_code == 404:
        flash(
            "VirusTotal has no existing report for this URL. It was not submitted for a new scan.",
            "warning",
        )
        return redirect(url_for("scan_detail", scan_id=scan_id))
    if response.status_code in (401, 403):
        app.logger.warning("VirusTotal rejected the configured API credential.")
        flash("The configured VirusTotal API credential was rejected.", "error")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    if response.status_code == 429:
        flash("VirusTotal's usage limit was reached. Try again later.", "warning")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    if response.status_code != 200:
        app.logger.warning(
            "VirusTotal returned HTTP %s.", response.status_code
        )
        flash("VirusTotal returned an unexpected response.", "error")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    try:
        payload = response.json()
    except requests.exceptions.JSONDecodeError:
        app.logger.warning("VirusTotal returned an unreadable JSON response.")
        flash("VirusTotal returned an unreadable response.", "error")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    if not isinstance(payload, dict):
        flash("VirusTotal returned an invalid response.", "error")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    data = payload.get("data")
    attributes = data.get("attributes") if isinstance(data, dict) else None
    stats = (
        attributes.get("last_analysis_stats")
        if isinstance(attributes, dict)
        else None
    )
    if not isinstance(stats, dict):
        app.logger.warning("VirusTotal response omitted analysis statistics.")
        flash("VirusTotal did not provide analysis statistics.", "error")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    valid_counts = [
        value
        for value in stats.values()
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0
    ]
    total_engines = sum(valid_counts)
    if any(
        not isinstance(value, int) or isinstance(value, bool) or value < 0
        for value in (malicious, suspicious)
    ):
        flash("VirusTotal returned invalid analysis statistics.", "error")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    flash(
        "VirusTotal's existing report lists {} malicious and {} suspicious "
        "detections among {} reported engine results. This is not a safety guarantee."
        .format(malicious, suspicious, total_engines),
        "warning" if malicious or suspicious else "success",
    )
    return redirect(url_for("scan_detail", scan_id=scan_id))


@app.get("/awareness")
def awareness():
    return render_template("awareness.html", active_page="awareness")


@app.get("/about")
def about():
    return render_template("about.html", active_page="about")


@app.get("/contact")
def contact():
    return render_template(
        "contact.html",
        active_page="contact",
        contact_email=app.config["CONTACT_EMAIL"],
    )


@app.get("/privacy")
def privacy():
    return render_template("privacy.html", active_page="privacy")


@app.get("/healthz")
def health_check():
    get_dashboard_counts(app.config["DATABASE"], g.owner_id)
    return jsonify(status="ok")


@app.errorhandler(404)
def handle_not_found(_error):
    return render_template("error.html", code=404, message="This page or scan was not found."), 404


@app.errorhandler(400)
def handle_bad_request(error):
    description = getattr(error, "description", "")
    message = (
        description
        if isinstance(description, str) and description
        else "The request was invalid. Check the form and try again."
    )
    return render_template("error.html", code=400, message=message), 400


@app.errorhandler(429)
def handle_rate_limit(_error):
    return render_template(
        "error.html",
        code=429,
        message="Too many requests. Please wait a moment before trying again.",
    ), 429


@app.errorhandler(CSRFError)
def handle_csrf_error(error):
    return render_template(
        "error.html",
        code=400,
        message="This form expired or could not be verified. Reload the page and try again.",
    ), 400


@app.errorhandler(RequestEntityTooLarge)
def handle_upload_too_large(_error):
    return _render_scanner(
        "The upload is too large. QR images must be 4 MB or smaller.",
        413,
        qr_page=request.path == "/qr-scan",
    )


@app.errorhandler(InternalServerError)
def handle_server_error(_error):
    app.logger.error("An unhandled error occurred while processing a request.")
    return render_template(
        "error.html",
        code=500,
        message="The request could not be completed. Please try again later.",
    ), 500


if __name__ == "__main__":
    if IS_PRODUCTION:
        raise RuntimeError("Use `python serve.py` for production; do not run Flask's development server.")
    app.run(host="127.0.0.1", port=5000, debug=False)
