from django.db import models
import time

class ThreatLog(models.Model):
    time = models.CharField(max_length=50)
    full_timestamp = models.CharField(max_length=100, blank=True, default='')
    attack = models.CharField(max_length=150)
    confidence = models.CharField(max_length=50)
    severity = models.CharField(max_length=50)
    risk_score = models.IntegerField(default=0)
    action = models.CharField(max_length=255, default='Logged')
    system_status = models.CharField(max_length=50, default='Safe')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-id']

    def to_dict(self):
        return {
            "id": self.id,
            "time": self.time,
            "full_timestamp": self.full_timestamp,
            "attack": self.attack,
            "confidence": self.confidence,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "action": self.action,
            "system_status": self.system_status,
        }

class BlockedIP(models.Model):
    ip = models.CharField(max_length=100, unique=True)
    blocked_at = models.FloatField(default=time.time)
    reason = models.CharField(max_length=255, default='Auto-defense firewall rule')
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.ip

class ConsoleUser(models.Model):
    username = models.CharField(max_length=150, unique=True)
    email = models.CharField(max_length=255, blank=True, default='')
    mobile = models.CharField(max_length=32, blank=True, default='')
    password = models.CharField(max_length=255)
    role = models.CharField(max_length=100, default='Admin')
    status = models.CharField(max_length=50, default='Active')
    last_active = models.CharField(max_length=100, default='Just Now')
    created_at = models.DateTimeField(auto_now_add=True)

    def to_dict(self):
        return {
            "username": self.username,
            "email": self.email,
            "mobile": self.mobile,
            "role": self.role,
            "status": self.status,
            "last_active": self.last_active
        }


class OTPChallenge(models.Model):
    challenge_id = models.CharField(max_length=64, unique=True)
    username = models.CharField(max_length=150)
    channel = models.CharField(max_length=20, default='email')  # 'email' or 'mobile'
    target = models.CharField(max_length=255)
    otp_code = models.CharField(max_length=12)
    expires_at = models.FloatField()
    attempts = models.IntegerField(default=0)
    verified = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

class SystemAlert(models.Model):
    title = models.CharField(max_length=255)
    message = models.TextField(blank=True, default='')
    severity = models.CharField(max_length=50, default='High')
    attack_type = models.CharField(max_length=100, default='Threat Detected')
    is_read = models.BooleanField(default=False)
    timestamp = models.CharField(max_length=100, default='')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-id']

    def to_dict(self):
        return {
            "id": self.id,
            "title": self.title,
            "message": self.message,
            "severity": self.severity,
            "attack_type": self.attack_type,
            "is_read": self.is_read,
            "timestamp": self.timestamp or self.created_at.strftime("%H:%M:%S")
        }

class ConsoleSetting(models.Model):
    key = models.CharField(max_length=100, unique=True)
    value = models.TextField()

    def __str__(self):
        return f"{self.key}={self.value}"
