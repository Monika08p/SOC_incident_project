import time
import psutil

def start_process_monitor():
    print("⚙ Process Monitoring Started")

    def monitor():
        while True:
            for process in psutil.process_iter(['pid', 'name']):
                if "encrypt" in process.info['name'].lower():
                    print("⚠ Suspicious process detected:", process.info['name'])
            time.sleep(5)

    import threading
    threading.Thread(target=monitor, daemon=True).start()
