<script>
function simulate() { fetch("/simulate"); }
function startAuto() { fetch("/start"); }
function stopAuto() { fetch("/stop"); }

function viewKillchain(user) {
    fetch(`/killchain/${user}`)
    .then(res => res.json())
    .then(data => {
        const kc = document.getElementById("killchain");
        kc.innerHTML = "";
        data.forEach(e => kc.innerHTML += e + "<br>");
    });
}

function generatePDF(user) {
    window.open(`/pdf/${user}`, "_blank");
}

function loadData() {
    fetch("/data")
    .then(res => res.json())
    .then(data => {
        const tbody = document.getElementById("incidents");
        const alerts = document.getElementById("alerts");
        tbody.innerHTML = "";
        alerts.innerHTML = "";

        data.incidents.forEach(e => {
            const tr = document.createElement("tr");
            tr.className = e.severity.toLowerCase();
            tr.innerHTML = `
              <td>${e.user}</td>
              <td>${e.type}</td>
              <td>${e.severity}</td>
              <td>${e.score}</td>
              <td>${e.mitre}</td>
              <td>${e.details}</td>
              <td>
                <button onclick="viewKillchain('${e.user}')">View Kill-chain</button>
                <button onclick="generatePDF('${e.user}')">Generate PDF</button>
              </td>`;
            tbody.appendChild(tr);

            const li = document.createElement("li");
            li.textContent = `${e.user} — ${e.type} — ${e.severity}`;
            alerts.appendChild(li);
        });
    });
}

setInterval(loadData, 2000);
</script>
