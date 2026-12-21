"""
Which methods a member has set up, and what follows from that for the login.
"""
from django.contrib.auth import get_user_model
from django.db.models import Exists, OuterRef, Subquery
from django_otp.plugins.otp_totp.models import TOTPDevice
from django_otp_webauthn.models import WebAuthnCredential

from juntagrico_mfa import conf
from juntagrico_mfa.models import BackupCode, BackupCodeDevice, SessionGeneration

TOTP = 'totp'
PASSKEY = 'passkey'
BACKUP_CODES = 'backup_codes'


def enabled(method):
    return bool(conf.get(method))


def any_enabled():
    return enabled(TOTP) or enabled(PASSKEY)


def totp_devices(user):
    return TOTPDevice.objects.devices_for_user(user, confirmed=True)


def passkeys(user):
    return WebAuthnCredential.objects.filter(user=user, confirmed=True)


def backup_code_device(user):
    return BackupCodeDevice.objects.devices_for_user(user, confirmed=True).first()


def has_totp(user):
    return enabled(TOTP) and user.is_authenticated and totp_devices(user).exists()


def has_passkey(user):
    return enabled(PASSKEY) and user.is_authenticated and passkeys(user).exists()


def has_backup_codes(user):
    if not (enabled(BACKUP_CODES) and user.is_authenticated):
        return False
    device = backup_code_device(user)
    return device is not None and device.remaining > 0


def has_method(user):
    """A method to log in with. Backup codes alone don't count, they are the fallback of the other methods."""
    return has_totp(user) or has_passkey(user)


def requires_verification(user):
    """After the login with the password, the account must verify with a second factor"""
    return has_method(user) or has_backup_codes(user)


def is_required(user):
    """The member must set up a method"""
    if not any_enabled() or not user.is_authenticated:
        return False
    required_for = conf.get('required_for')
    if required_for['superusers'] and user.is_superuser:
        return True
    if required_for['staff'] and user.is_staff:
        return True
    if required_for['permissions'] and user.get_all_permissions():
        return True
    groups = required_for['groups']
    if groups and (user.groups.all() if groups is True else user.groups.filter(name__in=groups)).exists():
        return True
    member = getattr(user, 'member', None)
    if member is None:
        return False
    if required_for['area_coordinators'] and member.area_access.filter(can_view_member=True).exists():
        return True
    return required_for['depot_coordinators'] and member.depot_access.filter(can_view_member=True).exists()


def strong_methods_count(user):
    """Methods to log in with (backup codes are only the fallback)"""
    count = 0
    if enabled(TOTP):
        count += totp_devices(user).count()
    if enabled(PASSKEY):
        count += passkeys(user).count()
    return count


def removal(user, method):
    """
    What removing one method (TOTP or PASSKEY) means:
    'refused': the last method of a member that must use one, it can only be replaced
    'new_password': no method is left and the password alone is used again: the member must set a new password
    'ok': the other methods stay
    """
    last = strong_methods_count(user) <= 1
    if last and is_required(user):
        return 'refused'
    if last:
        # with another method left, the password alone is not enough: it may stay
        return 'new_password'
    return 'ok'


def remove_backup_codes_without_method(user):
    """Backup codes are the fallback of the other methods: remove them with the last method"""
    if not has_method(user):
        BackupCodeDevice.objects.filter(user=user).delete()


class LoginState:
    """
    For MfaMiddleware on each request: the methods of an account and the generation of its sessions, in one query.
    Like has_totp, has_passkey, has_backup_codes and sessions.current.
    """

    def __init__(self, user):
        user_id = OuterRef('pk')
        row = get_user_model().objects.filter(pk=user.pk).values(
            generation=Subquery(SessionGeneration.objects.filter(user=user_id).values('generation')[:1]),
            totp=Exists(TOTPDevice.objects.filter(user=user_id, confirmed=True)),
            passkey=Exists(WebAuthnCredential.objects.filter(user=user_id, confirmed=True)),
            backup_codes=Exists(BackupCode.objects.filter(device__user=user_id, device__confirmed=True)),
        ).first() or {}
        self.generation = row.get('generation') or 0
        self.has_method = (enabled(TOTP) and row.get('totp', False)) or (enabled(PASSKEY) and row.get('passkey', False))
        self.has_backup_codes = enabled(BACKUP_CODES) and row.get('backup_codes', False)

    @property
    def requires_verification(self):
        return self.has_method or self.has_backup_codes
