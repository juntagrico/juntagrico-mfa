"""
Changes of the methods by the administration, e.g. after a member lost their phone.
They have the same consequences as when the member removes a method: other sessions end, the member gets an email.
"""
from django_otp.plugins.otp_totp.models import TOTPDevice
from django_otp_webauthn.models import WebAuthnCredential

from juntagrico_mfa import mailer, methods, sessions
from juntagrico_mfa.models import BackupCodeDevice


def notify(user, event, name=''):
    member = getattr(user, 'member', None)
    if member is not None:
        mailer.security_notice(member, event, name)


def removed(user, event, name=''):
    """After the administration removed a passkey or the authenticator app of the user"""
    methods.remove_backup_codes_without_method(user)
    # a stolen session can't continue with the removed method
    sessions.end_all(user)
    notify(user, event if methods.has_method(user) else 'mfa_reset', name)


def reset(user):
    """Removes all methods and backup codes: the user logs in with the password again (and sets up a new method)"""
    TOTPDevice.objects.filter(user=user).delete()
    WebAuthnCredential.objects.filter(user=user).delete()
    BackupCodeDevice.objects.filter(user=user).delete()
    sessions.end_all(user)
    notify(user, 'mfa_reset')
