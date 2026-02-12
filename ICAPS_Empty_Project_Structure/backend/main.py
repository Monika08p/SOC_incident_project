from flask import Flask, jsonify, render_template
import threading
import time

app = Flask(
    __name__,
    template_folder="../dashboard/templates",
    static_folder="../dashboard/static"
)

threat_count = 0
system_status = "SAFE"

# ---------- Threat Simulator ----------
def simulate_threats():
    global threat_count, system_status
    while True:
        time.sleep(4)
        threat_count += 1
        if threat_count % 3 == 0:
            system_status = "UNDER ATTACK"
        else:
            system_status = "SAFE"

threading.Thread(target=simulate_threats, daemon=True).start()

# ---------- Dashboard Route ----------
@app.route("/")
def dashboard():
    return render_template("index.html")

# ---------- API Route ----------
@app.route("/api/status")
def status():
    return jsonify({
        "threats": threat_count,
        "status": system_status
    })

if __name__ == "__main__":
    app.run(debug=True)
