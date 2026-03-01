from fastapi import FastAPI, UploadFile, File, HTTPException, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from cryptography.fernet import Fernet
import os
import shutil
import sqlite3
import time
from datetime import datetime

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- CONFIGURATION ---
PRIMARY_DIR = "cloud_storage"
BACKUP_DIR = "backup_storage"
os.makedirs(PRIMARY_DIR, exist_ok=True)
os.makedirs(BACKUP_DIR, exist_ok=True)
DB_NAME = "audit_system.db"

# --- CRITICAL: KEY PERSISTENCE ---
# We check if a key exists. If not, we make one.
# This ensures we can always decrypt our files.
KEY_FILE = "secret.key"

def load_key():
    if not os.path.exists(KEY_FILE):
        key = Fernet.generate_key()
        with open(KEY_FILE, "wb") as key_file:
            key_file.write(key)
    return open(KEY_FILE, "rb").read()

KEY = load_key()
cipher = Fernet(KEY)

# --- DATABASE ---
def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            user TEXT,
            action TEXT,
            filename TEXT,
            status TEXT,
            duration REAL
        )
    ''')
    conn.commit()
    conn.close()

init_db()

def log_action(user, action, filename, status, duration=0):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("INSERT INTO audit_logs (timestamp, user, action, filename, status, duration) VALUES (?, ?, ?, ?, ?, ?)",
                   (timestamp, user, action, filename, status, duration))
    conn.commit()
    conn.close()

# --- API ENDPOINTS ---

@app.post("/login")
def login(username: str = Form(...), password: str = Form(...)):
    # role-based authentication
    if username == "admin" and password == "admin123":
        log_action(username, "LOGIN", "N/A", "SUCCESS")
        return {"message": "Login Successful", "role": "admin"}
    
    elif username == "user" and password == "user123":
        log_action(username, "LOGIN", "N/A", "SUCCESS")
        return {"message": "Login Successful", "role": "user"}
    
    else:
        log_action(username, "LOGIN_ATTEMPT", "N/A", "FAILED")
        raise HTTPException(status_code=401, detail="Invalid Credentials")

@app.post("/upload")
async def upload_file(file: UploadFile = File(...)):
    start_time = time.time()
    try:
        file_data = await file.read()
        encrypted_data = cipher.encrypt(file_data)
        
        filename = file.filename + ".enc"
        primary_path = os.path.join(PRIMARY_DIR, filename)
        with open(primary_path, "wb") as f:
            f.write(encrypted_data)
            
        shutil.copy2(primary_path, os.path.join(BACKUP_DIR, filename))
        
        elapsed_time = round(time.time() - start_time, 4)
        log_action("Admin", "UPLOAD", file.filename, "SUCCESS", elapsed_time)
        return {"message": "File Encrypted & Stored!"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/files")
def list_files():
    """Returns a list of available encrypted files."""
    if not os.path.exists(PRIMARY_DIR):
        return []
    # Remove the .enc extension for display
    return [f.replace(".enc", "") for f in os.listdir(PRIMARY_DIR)]

@app.get("/download/{filename}")
def download_file(filename: str):
    """Decrypts and downloads a file."""
    try:
        # 1. Find the encrypted file
        enc_path = os.path.join(PRIMARY_DIR, filename + ".enc")
        if not os.path.exists(enc_path):
             raise HTTPException(status_code=404, detail="File not found")

        # 2. Decrypt it
        with open(enc_path, "rb") as f:
            encrypted_data = f.read()
        decrypted_data = cipher.decrypt(encrypted_data)

        # 3. Log it
        log_action("Admin", "ACCESS/DOWNLOAD", filename, "SUCCESS")

        # 4. Send back as a downloadable file
        return Response(content=decrypted_data, media_type="application/octet-stream", headers={
            "Content-Disposition": f"attachment; filename={filename}"
        })
    except Exception as e:
        log_action("Admin", "ACCESS_FAIL", filename, "FAILED")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/disaster")
def simulate_disaster():
    for filename in os.listdir(PRIMARY_DIR):
        os.remove(os.path.join(PRIMARY_DIR, filename))
    log_action("HACKER", "ATTACK", "ALL_FILES", "CRITICAL")
    return {"message": "Primary Storage Wiped!"}

@app.post("/restore")
def restore_data():
    count = 0
    for filename in os.listdir(BACKUP_DIR):
        if not os.path.exists(os.path.join(PRIMARY_DIR, filename)):
            shutil.copy2(os.path.join(BACKUP_DIR, filename), os.path.join(PRIMARY_DIR, filename))
            count += 1
    log_action("Admin", "RESTORE", f"{count} Files", "RESTORED")
    return {"message": "Data Restored."}

@app.get("/logs")
def get_logs():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM audit_logs ORDER BY id DESC")
    logs = cursor.fetchall()
    conn.close()
    return [{"id": r[0], "time": r[1].split(" ")[1], "user": r[2], "action": r[3], "file": r[4], "status": r[5]} for r in logs]