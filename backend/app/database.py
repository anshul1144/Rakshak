import os
import json
import time
import secrets
from typing import Dict, List

# Try importing pymongo
try:
    from pymongo import MongoClient
    import pymongo.errors
    PYMONGO_AVAILABLE = True
except ImportError:
    PYMONGO_AVAILABLE = False

DB_FILE = os.path.join(os.path.dirname(__file__), "threat_db.json")
MONGODB_URI = os.environ.get("MONGODB_URI", "mongodb://localhost:27017/")


def _default_seed_users() -> List[Dict]:
    return [
        {
            "username": "admin",
            "password": os.environ.get("AEGIS_DEFAULT_ADMIN_PASSWORD") or secrets.token_urlsafe(12),
            "role": "Admin",
        },
        {
            "username": "staff",
            "password": os.environ.get("AEGIS_DEFAULT_STAFF_PASSWORD") or secrets.token_urlsafe(12),
            "role": "Staff",
        },
    ]


class DatabaseManager:
    def __init__(self):
        self.client = None
        self.db = None
        self.mongodb_connected = False
        self.connection_error = None
        
        if PYMONGO_AVAILABLE:
            try:
                # 2 second timeout for connection attempt
                self.client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=2000)
                # Force connection check
                self.client.server_info()
                self.db = self.client["aegis_threat_db"]
                self.mongodb_connected = True
                print("[+] Successfully connected to MongoDB Threat History.")
            except Exception as e:
                self.connection_error = str(e)
                print(f"[-] MongoDB connection failed: {e}. Falling back to Local JSON database.")
                self.mongodb_connected = False
        else:
            print("[-] pymongo library is not installed. Falling back to Local JSON database.")

    def get_connection_status(self) -> Dict:
        safe_uri = MONGODB_URI.split("@")[-1] if "@" in MONGODB_URI else MONGODB_URI
        return {
            "connected": self.mongodb_connected,
            "type": "MongoDB" if self.mongodb_connected else "Local JSON Fallback",
            "uri": safe_uri if self.mongodb_connected else DB_FILE,
            "error": self.connection_error
        }

    def load_logs(self) -> List[Dict]:
        if self.mongodb_connected:
            try:
                logs_col = self.db["threat_logs"]
                # Fetch recent 50 logs, sorted by timestamp descending
                cursor = logs_col.find({}, {"_id": 0}).sort("full_timestamp", -1).limit(50)
                return list(cursor)
            except Exception as e:
                print(f"Error loading logs from MongoDB: {e}")
                
        # Fallback load
        return self._load_fallback().get("logs", [])

    def save_log(self, log_entry: Dict):
        if self.mongodb_connected:
            try:
                logs_col = self.db["threat_logs"]
                # Insert entry. Ignore _id if present in copy
                entry_copy = log_entry.copy()
                logs_col.insert_one(entry_copy)
                # Cap logs collection at 1000 items to avoid infinite growth in demo
                if logs_col.count_documents({}) > 1000:
                    oldest = list(logs_col.find().sort("full_timestamp", 1).limit(100))
                    for item in oldest:
                        logs_col.delete_one({"_id": item["_id"]})
                return
            except Exception as e:
                print(f"Error saving log to MongoDB: {e}")
                
        # Fallback save
        data = self._load_fallback()
        data["logs"].insert(0, log_entry)
        data["logs"] = data["logs"][:50]
        self._save_fallback(data)

    def load_blocked_ips(self) -> List[str]:
        if self.mongodb_connected:
            try:
                ips_col = self.db["blocked_ips"]
                cursor = ips_col.find({}, {"_id": 0, "ip": 1})
                return [item["ip"] for item in cursor]
            except Exception as e:
                print(f"Error loading blocked IPs from MongoDB: {e}")
                
        # Fallback load
        return self._load_fallback().get("blocked_ips", [])

    def add_blocked_ip(self, ip: str):
        if self.mongodb_connected:
            try:
                ips_col = self.db["blocked_ips"]
                if not ips_col.find_one({"ip": ip}):
                    ips_col.insert_one({"ip": ip, "blocked_at": time.time()})
                return
            except Exception as e:
                print(f"Error blocking IP in MongoDB: {e}")
                
        # Fallback save
        data = self._load_fallback()
        if ip not in data["blocked_ips"]:
            data["blocked_ips"].append(ip)
            self._save_fallback(data)

    def remove_blocked_ip(self, ip: str):
        if self.mongodb_connected:
            try:
                ips_col = self.db["blocked_ips"]
                ips_col.delete_one({"ip": ip})
                return
            except Exception as e:
                print(f"Error unblocking IP in MongoDB: {e}")
                
        # Fallback save
        data = self._load_fallback()
        if ip in data["blocked_ips"]:
            data["blocked_ips"].remove(ip)
            self._save_fallback(data)

    def load_users(self) -> List[Dict]:
        if self.mongodb_connected:
            try:
                users_col = self.db["users"]
                # If no users exist, seed default admin/staff
                if users_col.count_documents({}) == 0:
                    users_col.insert_many(_default_seed_users())
                cursor = users_col.find({}, {"_id": 0})
                return list(cursor)
            except Exception as e:
                print(f"Error loading users from MongoDB: {e}")
                
        # Fallback load
        return self._load_fallback().get("users", _default_seed_users())

    def add_user(self, user_entry: Dict):
        if self.mongodb_connected:
            try:
                users_col = self.db["users"]
                if not users_col.find_one({"username": user_entry["username"]}):
                    users_col.insert_one(user_entry.copy())
                return
            except Exception as e:
                print(f"Error adding user to MongoDB: {e}")
                
        # Fallback save
        data = self._load_fallback()
        if "users" not in data:
            data["users"] = []
        if not any(u["username"] == user_entry["username"] for u in data["users"]):
            data["users"].append(user_entry)
            self._save_fallback(data)

    def _load_fallback(self) -> Dict:
        if os.path.exists(DB_FILE):
            try:
                with open(DB_FILE, "r") as f:
                    data = json.load(f)
                    if "users" not in data:
                        data["users"] = _default_seed_users()
                    if "blocked_ips" not in data:
                        data["blocked_ips"] = []
                    if "logs" not in data:
                        data["logs"] = []
                    return data
            except Exception:
                pass
        return {
            "logs": [],
            "blocked_ips": [],
            "users": _default_seed_users()
        }

    def _save_fallback(self, data: Dict):
        try:
            with open(DB_FILE, "w") as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            print(f"Error saving to database: {e}")
