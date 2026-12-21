from django.apps import AppConfig
from django.utils.translation import gettext_lazy as _


class JuntagricoMfaConfig(AppConfig):
    name = 'juntagrico_mfa'
    verbose_name = _('Zwei-Faktor-Anmeldung')
    default_auto_field = 'django.db.models.BigAutoField'

    def ready(self):
        from juntagrico.util import addons
        addons.config.register_version(self.name)
        from juntagrico_mfa import checks, signals  # noqa: F401
