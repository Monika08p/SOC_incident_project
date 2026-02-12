function fetchStatus() {
    fetch("/api/status")
        .then(res => res.json())
        .then(data => {
            document.getElementById("threats").innerText = data.threats;
            document.getElementById("status").innerText = data.status;
        });
}

setInterval(fetchStatus, 2000);
