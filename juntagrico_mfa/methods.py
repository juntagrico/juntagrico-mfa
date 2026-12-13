"""
Which methods a member has set up, and what follows from that for the login.
"""
from django.db import transaction
from django_otp.plugins.otp_totp.models import TOTPDevice
from django_otp_webauthn.models import WebAuthnCredential

from juntagrico_mfa import conf
from juntagrico_mfa.models import BackupCodeDevice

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


def has_second_factor(user):
    """A code to enter after the password: from the authenticator app, or a backup code"""
    return has_totp(user) or has_backup_codes(user)


def password_replaced(user):
    """Accounts with a passkey can not log in with only their password"""
    return conf.get('passkey_replaces_password') and has_passkey(user)


def password_refused(user):
    """
    The password is refused: a passkey replaces it, and there is no second factor to go with it.
    With a second factor, the password works as for accounts with an authenticator app: never alone.
    """
    return password_replaced(user) and not has_second_factor(user)


def requires_verification(user):
    """After the login with the password, the account must verify with a second factor"""
    return has_totp(user) or has_backup_codes(user) or password_replaced(user)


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
    if groups and user.groups.filter(name__in=groups).exists():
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


def second_factor_devices(user):
    devices = []
    if has_totp(user):
        devices += list(totp_devices(user))
    if has_backup_codes(user):
        devices.append(backup_code_device(user))
    return devices


class Throttled(Exception):
    pass


def verify_code(user, code, devices=None):
    """
    The device that accepts the code (an authenticator app or a backup code), if any.
    Raises Throttled, if all devices wait after wrong codes (exponential back-off of django-otp).
    """
    if devices is None:
        devices = second_factor_devices(user)
    with transaction.atomic():
        # lock the devices against parallel attempts
        devices = [type(device).objects.select_for_update().get(pk=device.pk) for device in devices]
        allowed = [device for device in devices if device.verify_is_allowed()[0]]
        if devices and not allowed:
            raise Throttled()
        for device in allowed:
            if device.verify_token(code):
                return device
    return None
