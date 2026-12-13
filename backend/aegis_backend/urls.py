from django.contrib import admin
from django.urls import path
from aegis_core import views

urlpatterns = [
    path('admin/', admin.site.urls),
    
    # DB & Status
    path('db/status', views.db_status_view, name='db_status'),
    path('db/status/', views.db_status_view),
    
    # Auth
    path('auth/admin-status', views.auth_admin_status_view, name='auth_admin_status'),
    path('auth/signup', views.auth_signup_view, name='auth_signup'),
    path('auth/login', views.auth_login_view, name='auth_login'),
    
    # Telemetry & Stats
    path('stats', views.stats_view, name='stats'),
    path('logs', views.logs_view, name='logs'),
    path('settings', views.settings_view, name='settings'),
    path('users', views.users_view, name='users'),
    path('simulate', views.simulate_view, name='simulate'),
    path('telemetry/snapshot', views.telemetry_snapshot_view, name='telemetry_snapshot'),
    
    # Defense actions
    path('action/kill-process', views.action_kill_process, name='kill_process'),
    path('action/block-ip', views.action_block_ip, name='block_ip'),
    path('action/unblock-ip', views.action_unblock_ip, name='unblock_ip'),
    path('action/export-report', views.action_export_report, name='export_report'),
    path('action/scan-file', views.action_scan_file, name='scan_file'),
    
    # ML Model operations
    path('train/status', views.train_status_view, name='train_status'),
    path('train/download-sample', views.train_download_sample_view, name='download_sample'),
    path('train/upload', views.train_upload_view, name='train_upload'),
    path('detect', views.detect_view, name='detect'),

    # Interactive Notification Bell endpoints
    path('notifications', views.notifications_list_view, name='notifications_list'),
    path('notifications/read', views.notifications_read_view, name='notifications_read'),
    path('notifications/clear', views.notifications_clear_view, name='notifications_clear'),
]
