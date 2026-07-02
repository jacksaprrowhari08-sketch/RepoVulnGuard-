import os
import sys
import logging

from flask import Flask, render_template, request
from analysis import run_analysis

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("app.log"),
    ],
)
log = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = os.urandom(24).hex()


@app.after_request
def add_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "script-src 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    error = None

    if request.method == "POST":
        org = request.form.get("organization", "").strip()

        if not org:
            error = "Please enter a GitHub organization name."
        else:
            log.info("Web request received for organization: %s", org)
            try:
                result = run_analysis(org)
                if "error" in result:
                    error = result["error"]
                    result = None
            except Exception:
                log.exception("Analysis failed for org: %s", org)
                error = "An unexpected error occurred during analysis. Check the logs for details."

    return render_template("index.html", result=result, error=error)


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", message="Page not found"), 404


@app.errorhandler(500)
def server_error(e):
    return render_template("error.html", message="Internal server error"), 500


if __name__ == "__main__":
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        print("=" * 60)
        print("ERROR: GITHUB_TOKEN environment variable is not set!")
        print("=" * 60)
        print("")
        print("Windows CMD:    set GITHUB_TOKEN=your_token_here")
        print("PowerShell:     $env:GITHUB_TOKEN=\"your_token_here\"")
        print("Linux/Mac:      export GITHUB_TOKEN=your_token_here")
        print("")
        sys.exit(1)

    log.info("Starting RepoVulnGuard on http://0.0.0.0:5000")
    app.run(host="0.0.0.0", port=5000, debug=False)
