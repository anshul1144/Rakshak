import os
import re
import json
import time
import secrets
from typing import Dict, List, Optional
from django.conf import settings
from django.db import connection
from .models import ThreatLog, BlockedIP, ConsoleUser, SystemAlert, ConsoleSetting, OTPChallenge

def get_connection_status() -> Dict:
    try:
        connection.ensure_connection()
        db_path = str(settings.DATABASES['default']['NAME'])
        return {
            "connected": True,
            "type": "Django SQLite Active",
            "uri": f"sqlite:///{db_path}",
            "error": None
        }
    except Exception as e:
        return {
            "connected": False,
            "type": "Django SQLite",
            "uri": "sqlite",
            "error": str(e)
        }

def _default_password(env_var: str) -> str:
    val = os.environ.get(env_var, "").strip()
    return val if val else secrets.token_urlsafe(12)


def seed_initial_data():
    """Migrate legacy JSON data and ensure default admin/staff accounts exist."""
    try:
        # 1. Ensure default users exist
        if not ConsoleUser.objects.exists():
            ConsoleUser.objects.create(username="admin", password=_default_password("AEGIS_DEFAULT_ADMIN_PASSWORD"), role="Admin", status="Active", last_active="Just Now")
            ConsoleUser.objects.create(username="staff", password=_default_password("AEGIS_DEFAULT_STAFF_PASSWORD"), role="Staff", status="Active", last_active="10 mins ago")
            ConsoleUser.objects.create(username="analyst_sarah", password=_default_password("AEGIS_DEFAULT_ANALYST_PASSWORD"), role="Threat Analyst", status="Active", last_active="2 mins ago")
            ConsoleUser.objects.create(username="auditor_james", password=_default_password("AEGIS_DEFAULT_AUDITOR_PASSWORD"), role="Auditor", status="Offline", last_active="1 hour ago")

        # 2. Check for legacy JSON database to import logs & blocked IPs
        legacy_json = os.path.join(settings.BASE_DIR, "app", "threat_db.json")
        if os.path.exists(legacy_json) and not ThreatLog.objects.exists():
            try:
                with open(legacy_json, "r") as f:
                    data = json.load(f)
                    for log in data.get("logs", []):
                        ThreatLog.objects.create(
                            time=log.get("time", ""),
                            full_timestamp=log.get("full_timestamp", ""),
                            attack=log.get("attack", "Threat"),
                            confidence=str(log.get("confidence", "95%")),
                            severity=log.get("severity", "Medium"),
                            risk_score=int(log.get("risk_score", 50)),
                            action=log.get("action", "Logged"),
                            system_status=log.get("system_status", "Safe")
                        )
                    for ip in data.get("blocked_ips", []):
                        if not BlockedIP.objects.filter(ip=ip).exists():
                            BlockedIP.objects.create(ip=ip)
            except Exception as ex:
                print(f"[!] Legacy JSON seed note: {ex}")

        # 3. Seed default alerts if none exist
        if not SystemAlert.objects.exists():
            SystemAlert.objects.create(
                title="System Initialized",
                message="Aegis AI Threat Detection Engine started in Django SQLite mode.",
                severity="Info",
                attack_type="System",
                is_read=False,
                timestamp=time.strftime("%H:%M:%S")
            )
    except Exception as e:
        print(f"[!] Data seed skipped: {e}")

def load_logs(limit: int = 50) -> List[Dict]:
    try:
        logs = ThreatLog.objects.all()[:limit]
        return [log.to_dict() for log in logs]
    except Exception as e:
        print(f"Error loading logs: {e}")
        return []

def save_log(log_entry: Dict):
    try:
        ThreatLog.objects.create(
            time=log_entry.get("time", time.strftime("%H:%M:%S")),
            full_timestamp=log_entry.get("full_timestamp", time.strftime("%Y-%m-%d %H:%M:%S")),
            attack=log_entry.get("attack", "Unknown"),
            confidence=str(log_entry.get("confidence", "90%")),
            severity=log_entry.get("severity", "Medium"),
            risk_score=int(log_entry.get("risk_score", 0)),
            action=log_entry.get("action", "Logged"),
            system_status=log_entry.get("system_status", "Safe")
        )
        # Also create a SystemAlert for notifications
        if log_entry.get("attack") != "Normal":
            SystemAlert.objects.create(
                title=f"{log_entry.get('attack')} Detected",
                message=f"Threat classified with {log_entry.get('confidence')} confidence. Action: {log_entry.get('action')}",
                severity=log_entry.get("severity", "High"),
                attack_type=log_entry.get("attack", "Threat"),
                is_read=False,
                timestamp=log_entry.get("time", time.strftime("%H:%M:%S"))
            )
        # Cap logs at 1000 to keep DB lean
        count = ThreatLog.objects.count()
        if count > 1000:
            oldest_ids = ThreatLog.objects.order_by('id').values_list('id', flat=True)[:100]
            ThreatLog.objects.filter(id__in=list(oldest_ids)).delete()
    except Exception as e:
        print(f"Error saving log: {e}")

def load_blocked_ips() -> List[str]:
    try:
        return list(BlockedIP.objects.values_list('ip', flat=True))
    except Exception as e:
        print(f"Error loading blocked IPs: {e}")
        return []

def add_blocked_ip(ip: str):
    try:
        BlockedIP.objects.get_or_create(ip=ip, defaults={"blocked_at": time.time()})
    except Exception as e:
        print(f"Error adding blocked IP: {e}")

def remove_blocked_ip(ip: str):
    try:
        BlockedIP.objects.filter(ip=ip).delete()
    except Exception as e:
        print(f"Error unblocking IP: {e}")

def load_users() -> List[Dict]:
    try:
        users = ConsoleUser.objects.all()
        if not users.exists():
            seed_initial_data()
            users = ConsoleUser.objects.all()
        return [
            {
                "username": u.username,
                "email": u.email,
                "mobile": u.mobile,
                "role": u.role,
                "status": u.status,
                "last_active": u.last_active
            }
            for u in users
        ]
    except Exception as e:
        print(f"Error loading users: {e}")
        return [
            {"username": "admin", "email": "", "mobile": "", "role": "Admin", "status": "Active", "last_active": "Just Now"},
            {"username": "staff", "email": "", "mobile": "", "role": "Staff", "status": "Active", "last_active": "Just Now"}
        ]

def normalize_mobile(mobile: str) -> str:
    digits = re.sub(r'\D', '', mobile or '')
    return digits

def has_registered_admin() -> bool:
    try:
        admins = ConsoleUser.objects.filter(role__icontains="admin")
        for a in admins:
            if (a.email or "").strip() and (a.mobile or "").strip():
                return True
        return False
    except Exception:
        return False

def find_user_by_identifier(identifier: str) -> Optional[ConsoleUser]:
    ident = (identifier or "").strip()
    if not ident:
        return None
    lower = ident.lower()
    norm_mob = normalize_mobile(ident)
    for u in ConsoleUser.objects.all():
        if u.username.lower() == lower:
            return u
        if u.email and u.email.lower() == lower:
            return u
        if norm_mob and u.mobile and normalize_mobile(u.mobile) == norm_mob:
            return u
    return None

def add_user(user_entry: Dict):
    try:
        defaults = {
            "password": user_entry.get("password") or _default_password("AEGIS_DEFAULT_ADMIN_PASSWORD"),
            "role": user_entry.get("role", "Admin"),
            "status": "Active",
            "last_active": "Just Now",
        }
        if "email" in user_entry:
            defaults["email"] = (user_entry.get("email") or "").strip().lower()
        if "mobile" in user_entry:
            defaults["mobile"] = (user_entry.get("mobile") or "").strip()
        ConsoleUser.objects.update_or_create(
            username=user_entry["username"].strip(),
            defaults=defaults
        )
    except Exception as e:
        print(f"Error adding user: {e}")

def update_or_create_user(user_entry: Dict):
    return add_user(user_entry)

def create_otp_challenge(username: str, channel: str, target: str, ttl_seconds: int = 300) -> OTPChallenge:
    challenge_id = secrets.token_hex(16)
    otp_code = str(secrets.randbelow(900000) + 100000)
    expires_at = time.time() + ttl_seconds
    OTPChallenge.objects.filter(username=username, verified=False).delete()
    return OTPChallenge.objects.create(
        challenge_id=challenge_id,
        username=username,
        channel=channel,
        target=target,
        otp_code=otp_code,
        expires_at=expires_at,
    )

def get_otp_challenge(challenge_id: str) -> Optional[OTPChallenge]:
    try:
        return OTPChallenge.objects.get(challenge_id=challenge_id)
    except OTPChallenge.DoesNotExist:
        return None

def get_alerts(limit: int = 20) -> List[Dict]:
    try:
        alerts = SystemAlert.objects.all()[:limit]
        return [a.to_dict() for a in alerts]
    except Exception as e:
        print(f"Error getting alerts: {e}")
        return []

def get_unread_alerts_count() -> int:
    try:
        return SystemAlert.objects.filter(is_read=False).count()
    except Exception as e:
        return 0

def mark_all_alerts_read():
    try:
        SystemAlert.objects.filter(is_read=False).update(is_read=True)
    except Exception as e:
        print(f"Error marking alerts read: {e}")

def clear_all_alerts():
    try:
        SystemAlert.objects.all().delete()
    except Exception as e:
        print(f"Error clearing alerts: {e}")
