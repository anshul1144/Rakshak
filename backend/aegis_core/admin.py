from django.contrib import admin
from .models import ThreatLog, BlockedIP, ConsoleUser, SystemAlert, ConsoleSetting

@admin.register(ThreatLog)
class ThreatLogAdmin(admin.ModelAdmin):
    list_display = ('time', 'attack', 'severity', 'confidence', 'risk_score', 'action')
    list_filter = ('severity', 'attack')
    search_fields = ('attack', 'action')

@admin.register(BlockedIP)
class BlockedIPAdmin(admin.ModelAdmin):
    list_display = ('ip', 'blocked_at', 'reason')
    search_fields = ('ip',)

@admin.register(ConsoleUser)
class ConsoleUserAdmin(admin.ModelAdmin):
    list_display = ('username', 'role', 'status', 'last_active')
    search_fields = ('username', 'role')

@admin.register(SystemAlert)
class SystemAlertAdmin(admin.ModelAdmin):
    list_display = ('title', 'severity', 'is_read', 'timestamp')
    list_filter = ('severity', 'is_read')

@admin.register(ConsoleSetting)
class ConsoleSettingAdmin(admin.ModelAdmin):
    list_display = ('key', 'value')
