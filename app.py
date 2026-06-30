"""
FakeGuard — Static Fake-Software / Scareware Detector
Backend: Flask

Accepts an uploaded .exe file, runs static analysis (analyzer.py),
scores the result (scoring.py), and returns a JSON verdict to the dashboard.
The file is NEVER executed — only its bytes/metadata are inspected.
"""

import os
import uuid
from flask import Flask, render_template, request, jsonify

from analyzer import analyze_file
from scoring import score_report

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-secret-change-me"

UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

MAX_FILE_SIZE_MB = 500


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded."}), 400

    uploaded = request.files["file"]
    if uploaded.filename == "":
        return jsonify({"error": "No file selected."}), 400

    # Save with a random name on disk (avoid path issues), keep original name for display
    original_filename = uploaded.filename
    temp_name = f"{uuid.uuid4().hex}_{original_filename}"
    temp_path = os.path.join(UPLOAD_DIR, temp_name)
    uploaded.save(temp_path)

    size_mb = os.path.getsize(temp_path) / (1024 * 1024)
    if size_mb > MAX_FILE_SIZE_MB:
        os.remove(temp_path)
        return jsonify({"error": f"File too large ({size_mb:.1f} MB). Limit is {MAX_FILE_SIZE_MB} MB."}), 400

    try:
        report = analyze_file(temp_path, original_filename)
        verdict = score_report(report)
    finally:
        # Clean up — never keep uploaded files around longer than needed
        if os.path.exists(temp_path):
            os.remove(temp_path)

    return jsonify({"report": report, "verdict": verdict})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)