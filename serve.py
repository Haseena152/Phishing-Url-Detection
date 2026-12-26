"""Run the Flask application with Waitress instead of Flask's dev server."""

import os

from waitress import serve

from app import app


def main():
    production = app.config["APP_ENV"] == "production"
    host = os.environ.get("HOST", "0.0.0.0" if production else "127.0.0.1")
    try:
        port = int(os.environ.get("PORT", "8080" if production else "5001"))
        threads = int(os.environ.get("WAITRESS_THREADS", "4"))
    except ValueError as error:
        raise RuntimeError("PORT and WAITRESS_THREADS must be integers.") from error
    if not 1 <= port <= 65535 or not 1 <= threads <= 64:
        raise RuntimeError("PORT or WAITRESS_THREADS is outside the supported range.")

    serve(
        app,
        host=host,
        port=port,
        threads=threads,
        max_request_body_size=app.config["MAX_CONTENT_LENGTH"],
    )


if __name__ == "__main__":
    main()
