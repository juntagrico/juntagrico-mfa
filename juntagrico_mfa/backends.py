"""
Authentication backend for passkeys. In AUTHENTICATION_BACKENDS, next to the password backends:

    AUTHENTICATION_BACKENDS = (
        'axes.backends.AxesStandaloneBackend',  # optional, first
        'juntagrico_mfa.backends.PasskeyBackend',
        'juntagrico.util.auth.AuthenticateWithEmail',
    )

The password backends stay as they are: after the password, MfaMiddleware asks for the second factor.
A backend whose login counts as two factors on its own (e.g. a login with a provider that asks for two factors)
sets is_2fa_equivalent = True: MfaMiddleware asks for no second factor after it.
"""
from functools import cache

from django.contrib.auth import BACKEND_SESSION_KEY
from django.utils.module_loading import import_string
from django_otp_webauthn.backends import WebAuthnBackend
from juntagrico.entity.member import Member

PASSKEY_BACKEND = 'juntagrico_mfa.backends.PasskeyBackend'


class PasskeyBackend(WebAuthnBackend):
    """Login with a passkey, only for active members. Also keeps their sessions, deactivated members are logged out."""
    # django-otp-webauthn also verifies the session with the passkey (otp_login)
    is_2fa_equivalent = True

    def user_can_authenticate(self, user):
        try:
            return super().user_can_authenticate(user) and not user.member.inactive
        except Member.DoesNotExist:
            return False


@cache
def is_2fa_equivalent(backend_path):
    """Whether a login with the backend (its path, as in AUTHENTICATION_BACKENDS) counts as two factors"""
    if not backend_path:
        return False
    try:
        return getattr(import_string(backend_path), 'is_2fa_equivalent', False) is True
    except ImportError:
        return False


def is_verified(request):
    """The session is verified: with a second factor (django-otp), or logged in with a backend that counts as two"""
    return request.user.is_verified() or is_2fa_equivalent(request.session.get(BACKEND_SESSION_KEY))
