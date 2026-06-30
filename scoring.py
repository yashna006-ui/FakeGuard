"""
scoring.py
Turns the list of check results from analyzer.py into a final verdict.

Each failed check ("passed": False) adds 1 point of risk.
Checks with "passed": None (skipped, e.g. missing dependency) are ignored.
"""

def score_report(report):
    failed = [c for c in report["checks"] if c["passed"] is False]
    skipped = [c for c in report["checks"] if c["passed"] is None]
    risk_score = len(failed)

    if risk_score >= 4:
        verdict = "LIKELY FAKE"
        verdict_class = "danger"
        summary = "Multiple strong red flags found. Treat this file as malicious — do not run it."
    elif risk_score >= 2:
        verdict = "SUSPICIOUS"
        verdict_class = "warn"
        summary = "Some red flags found. Verify the source before running this file."
    else:
        verdict = "LIKELY SAFE"
        verdict_class = "safe"
        summary = "No major red flags found in static analysis."

    awareness_note = (
        "This result is based only on the file itself — its signature, name, size, "
        "embedded text, and hash. It cannot verify the website you downloaded it from, "
        "whether the file matches what was advertised, or what the file does once installed. "
        "Always confirm a download came from the source you actually intended before running it."
    )

    return {
        "verdict": verdict,
        "verdict_class": verdict_class,
        "summary": summary,
        "risk_score": risk_score,
        "max_score": len(report["checks"]) - len(skipped),
        "failed_count": len(failed),
        "skipped_count": len(skipped),
        "awareness_note": awareness_note,
    }