import os
import shutil
import hashlib
from datetime import datetime
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext

# --- Logic Functions ---

def load_signatures(filename="signatures.txt"):
    signatures = []
    try:
        with open(filename, "r") as file:
            for line in file:
                line = line.strip().lower()
                if line:
                    signatures.append(line)
    except FileNotFoundError:
        pass  # No error message in GUI, just empty signatures
    return signatures

def file_hash(filepath, algo='md5'):
    h = hashlib.new(algo)
    try:
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(4096)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None

def scan_file(filepath, signatures):
    detected = []
    for algo in ['md5', 'sha256']:
        hashval = file_hash(filepath, algo)
        if hashval and hashval in signatures:
            detected.append((algo, hashval))
    return detected

def quarantine_file(filepath, quarantine_dir="quarantine"):
    filename = os.path.basename(filepath)
    dest = os.path.join(quarantine_dir, filename)
    try:
        shutil.move(filepath, dest)
        return True, dest
    except Exception as e:
        return False, str(e)

def scan_path(path, signatures):
    infected_files = []
    scanned_files = []
    if os.path.isfile(path):
        scanned_files.append(path)
        det = scan_file(path, signatures)
        if det:
            infected_files.append((path, det))
    elif os.path.isdir(path):
        for filename in os.listdir(path):
            file_path = os.path.join(path, filename)
            if os.path.isfile(file_path):
                scanned_files.append(file_path)
                det = scan_file(file_path, signatures)
                if det:
                    infected_files.append((file_path, det))
    return scanned_files, infected_files

def log_scan(path, scanned_files, infected, quarantined):
    with open("scan_log.txt", "a") as log:
        log.write(f"---\nScan on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        log.write(f"Scanned path: {path}\n")
        log.write(f"Files scanned: {len(scanned_files)}\n")
        if infected:
            log.write("Infected files found:\n")
            for f, det in infected:
                log.write(f" - {f} | Detected: {', '.join([f'{a}:{h}' for a, h in det])}\n")
        else:
            log.write("No infected files found.\n")
        if quarantined:
            log.write("Quarantined files:\n")
            for f in quarantined:
                log.write(f" - {f}\n")
        log.write("\n")

# --- GUI ---

class AntivirusGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Simple Antivirus (Tkinter)")
        self.root.geometry("600x400")
        self.signatures = load_signatures()
        self.create_widgets()

    def create_widgets(self):
        # Frame for buttons
        frame = tk.Frame(self.root)
        frame.pack(pady=10)

        self.path_var = tk.StringVar()

        tk.Button(frame, text="Select File", command=self.select_file).pack(side=tk.LEFT, padx=5)
        tk.Button(frame, text="Select Folder", command=self.select_folder).pack(side=tk.LEFT, padx=5)
        tk.Entry(frame, textvariable=self.path_var, width=40).pack(side=tk.LEFT, padx=5)
        tk.Button(frame, text="Scan", command=self.start_scan).pack(side=tk.LEFT, padx=5)

        # Text area for results
        self.text = scrolledtext.ScrolledText(self.root, width=80, height=18, state='disabled')
        self.text.pack(padx=10, pady=10)

    def select_file(self):
        path = filedialog.askopenfilename()
        if path:
            self.path_var.set(path)

    def select_folder(self):
        path = filedialog.askdirectory()
        if path:
            self.path_var.set(path)

    def write_text(self, message):
        self.text.config(state='normal')
        self.text.insert(tk.END, message + "\n")
        self.text.see(tk.END)
        self.text.config(state='disabled')

    def start_scan(self):
        path = self.path_var.get().strip()
        if not path:
            messagebox.showwarning("No Path", "Please select a file or folder to scan.")
            return
        self.text.config(state='normal')
        self.text.delete(1.0, tk.END)
        self.text.config(state='disabled')
        self.write_text(f"Loaded {len(self.signatures)} virus signatures (hashes).")
        self.write_text(f"Scanning: {path}\n")
        scanned, infected = scan_path(path, self.signatures)
        quarantined = []
        if infected:
            self.write_text("Scan complete! Infected files found:")
            for file_path, detections in infected:
                self.write_text(f"- {file_path}")
                for algo, hashval in detections:
                    self.write_text(f"    Detected {algo.upper()} hash: {hashval}")
                # Ask if user wants to quarantine
                res = messagebox.askyesno("Quarantine?", f"Infected file found:\n{file_path}\nQuarantine it?")
                if res:
                    success, msg = quarantine_file(file_path)
                    if success:
                        quarantined.append(msg)
                        self.write_text(f"    [QUARANTINED] Moved to: {msg}")
                    else:
                        self.write_text(f"    [ERROR] Could not quarantine: {msg}")
        else:
            self.write_text("Scan complete! No infected files found.")
        log_scan(path, scanned, infected, quarantined)
        self.write_text("\nScan results have been logged to scan_log.txt.")

if __name__ == "__main__":
    # Ensure quarantine directory exists
    if not os.path.exists("quarantine"):
        os.makedirs("quarantine")
    root = tk.Tk()
    app = AntivirusGUI(root)
    root.mainloop()
