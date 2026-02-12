# app.py
from flask import Flask, render_template, jsonify, send_file, request
from correlate import correlate_events, get_killchain_for_user, load_logs
import json, io
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from datetime import datetime

app = Flask(__name__)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/get_incidents")
def get_incidents():
    incidents = correlate_events()
    return jsonify(incidents)

@app.route("/simulate_once", methods=["POST","GET"])
def simulate_once():
    # quick simulate single event (uses simulate.append_event if present)
    try:
        import simulate
        simulate.append_event()
        return ("OK",200)
    except Exception as e:
        return (str(e),500)

@app.route("/killchain/<user>")
def killchain(user):
    chain = get_killchain_for_user(user)
    return jsonify({"user": user, "killchain": chain})

@app.route("/report/<user>")
def report_user(user):
    # generate PDF report for user incidents
    incidents = [i for i in correlate_events() if i.get("user")==user]
    buffer = io.BytesIO()
    p = canvas.Canvas(buffer, pagesize=A4)
    width, height = A4
    y = height - 50

    p.setFont("Helvetica-Bold", 16)
    p.drawString(40, y, f"SOC Incident Report — {user}")
    y -= 30
    p.setFont("Helvetica", 10)
    p.drawString(40, y, f"Generated: {datetime.utcnow().isoformat()} UTC")
    y -= 20

    if not incidents:
        p.drawString(40, y, "No incidents found for this user.")
        p.showPage()
        p.save()
        buffer.seek(0)
        return send_file(buffer, as_attachment=True, download_name=f"report_{user}.pdf", mimetype='application/pdf')

    for inc in incidents:
        if y < 120:
            p.showPage()
            y = height - 50
        p.setFont("Helvetica-Bold", 12)
        p.drawString(40, y, f"Incident: {inc.get('type')}  |  Severity: {inc.get('severity')}  |  Score: {inc.get('score')}")
        y -= 18
        p.setFont("Helvetica", 10)
        p.drawString(40, y, f"MITRE: {inc.get('mitre')}")
        y -= 14
        p.drawString(40, y, f"Details: {inc.get('details')}")
        y -= 14
        p.drawString(40, y, "Timeline:")
        y -= 14
        for t in inc.get("timeline", [])[:15]:
            p.drawString(60, y, f"- {t}")
            y -= 12
            if y < 80:
                break
        y -= 12

    p.showPage()
    p.save()
    buffer.seek(0)
    return send_file(buffer, as_attachment=True, download_name=f"report_{user}.pdf", mimetype='application/pdf')

if __name__ == "__main__":
    app.run(debug=True)
