import time

def start_network_monitor():
    print("🌐 Network Monitoring Started")

    def monitor():
        while True:
            print("📡 Monitoring network traffic...")
            time.sleep(5)

    import threading
    threading.Thread(target=monitor, daemon=True).start()
