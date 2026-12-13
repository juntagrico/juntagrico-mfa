"""
Authentication backend for passkeys. In AUTHENTICATION_BACKENDS, next to the password backends:

    AUTHENTICATION_BACKENDS = (
        'axes.backends.AxesStandaloneBackend',  # optional, first
        'juntagrico_mfa.backends.PasskeyBackend',
        'juntagrico.util.auth.AuthenticateWithEmail',
    )

The password backends stay as they are: after the password, MfaMiddleware asks for the second factor.
"""
from django_otp_webauthn.backends import WebAuthnBackend
from juntagrico.entity.member import Member

PASSKEY_BACKEND = 'juntagrico_mfa.backends.PasskeyBackend'


class PasskeyBackend(WebAuthnBackend):
    """Login with a passkey, only for active members. Also keeps their sessions, deactivated members are logged out."""

    def user_can_authenticate(self, user):
        try:
            return super().user_can_authenticate(user) and not user.member.inactive
        except Member.DoesNotExist:
            return False
