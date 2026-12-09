import secrets

from django.conf import settings
from django.contrib.auth.models import User
from django.db import models, transaction
from django.utils.crypto import salted_hmac
from django.utils.translation import gettext_lazy as _
from django_otp.models import Device, ThrottlingMixin, TimestampMixin

# without similar looking characters: 0/o, 1/i/l
CODE_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789'
CODE_LENGTH = 10


def generate_code():
    code = ''.join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))
    return f'{code[:5]}-{code[5:]}'


def normalize_code(code):
    return ''.join(code.split()).replace('-', '').lower()


class BackupCodeDevice(TimestampMixin, ThrottlingMixin, Device):
    """
    Single use codes to log in, if the other methods are not available.
    Only hashes of the codes are stored: the codes are shown once, when they are generated.
    With 10 random characters (about 49 bits), a fast hash is enough. It is an HMAC with SECRET_KEY: the database alone
    is not enough to find the codes. Codes hashed with a key in SECRET_KEY_FALLBACKS still work.
    """
    salt = models.CharField(max_length=32, default='')

    class Meta(Device.Meta):
        verbose_name = _('Backup-Codes')
        verbose_name_plural = _('Backup-Codes')

    def hash(self, code, secret=None):
        return salted_hmac(
            'juntagrico_mfa.backup_code', f'{self.salt}{normalize_code(code)}', secret=secret, algorithm='sha256'
        ).hexdigest()

    def hashes(self, code):
        """The hash with SECRET_KEY and with each of SECRET_KEY_FALLBACKS"""
        return [self.hash(code, secret) for secret in [settings.SECRET_KEY, *settings.SECRET_KEY_FALLBACKS]]

    def set_codes(self, codes):
        """Replaces the codes by the given ones. The device must be saved."""
        with transaction.atomic():
            self.salt = secrets.token_hex(16)
            self.confirmed = True
            self.throttle_reset(commit=False)
            self.save()
            self.codes.all().delete()
            BackupCode.objects.bulk_create([BackupCode(device=self, code_hash=self.hash(code)) for code in codes])

    @property
    def remaining(self):
        return self.codes.count()

    def verify_token(self, token):
        verify_allowed, _ = self.verify_is_allowed()
        if not verify_allowed:
            return False
        deleted, _ = self.codes.filter(code_hash__in=self.hashes(token)).delete()
        if deleted:
            self.throttle_reset()
            self.set_last_used_timestamp(commit=True)
            return True
        self.throttle_increment()
        return False

    def get_throttle_factor(self):
        return 1


class BackupCode(models.Model):
    device = models.ForeignKey(BackupCodeDevice, on_delete=models.CASCADE, related_name='codes')
    code_hash = models.CharField(max_length=64, db_index=True)

    class Meta:
        verbose_name = _('Backup-Code')
        verbose_name_plural = _('Backup-Codes')


class SessionGeneration(models.Model):
    """
    Sessions of older generations are logged out (see juntagrico_mfa.sessions): ends all sessions of an account,
    independent of the session engine.
    """
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='+')
    generation = models.PositiveIntegerField(default=0)

    class Meta:
        verbose_name = _('Sitzungs-Generation')
        verbose_name_plural = _('Sitzungs-Generationen')


class MfaAccount(User):
    """The methods of a user, for the administration (admin "Zwei-Faktor-Anmeldungen")"""

    class Meta:
        proxy = True
        verbose_name = _('Zwei-Faktor-Anmeldung')
        verbose_name_plural = _('Zwei-Faktor-Anmeldungen')
        default_permissions = ('view',)
        permissions = [('reset_mfaaccount', _('Kann die Zwei-Faktor-Anmeldung zurücksetzen'))]
