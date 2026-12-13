from django.apps import AppConfig

class AegisCoreConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'aegis_core'
    verbose_name = 'Aegis Threat Ops Core'

    def ready(self):
        # We start background daemon when server starts (checked in telemetry.py)
        pass
