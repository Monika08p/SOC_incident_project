import time

def start_file_monitor():
    print("📂 File Monitoring Started")

    # Demo purpose infinite loop
    def monitor():
        while True:
            print("✔ Checking file activities...")
            time.sleep(5)

    import threading
    threading.Thread(target=monitor, daemon=True).start()
