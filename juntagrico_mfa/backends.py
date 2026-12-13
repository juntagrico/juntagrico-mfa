"""
Authentication backends. In AUTHENTICATION_BACKENDS, instead of the ones of juntagrico and Django:

    AUTHENTICATION_BACKENDS = (
        'axes.backends.AxesStandaloneBackend',  # optional, first
        'juntagrico_mfa.backends.PasskeyBackend',
        'juntagrico_mfa.backends.AuthenticateWithEmail',
    )

Other password backends (e.g. of the project): with passkey_replaces_password. Backends that a passkey does not replace
(e.g. with tokens) stay as they are.
"""
import functools

from django.conf import settings
from django.contrib.auth import backends
from django.core.exceptions import PermissionDenied
from django.utils.module_loading import import_string
from django.utils.translation import gettext as _
from django_otp_webauthn.backends import WebAuthnBackend
from juntagrico.entity.member import Member
from juntagrico.util import auth

from juntagrico_mfa import methods

PASSKEY_BACKEND = 'juntagrico_mfa.backends.PasskeyBackend'


def passkey_replaces_password(backend_class):
    """
    For password backends: a passkey replaces the password.
    If the backend accepts the password of an account with a passkey, the login is refused, with a message.
    With a second factor (authenticator app or backup codes), the password still works, followed by the code
    (MfaMiddleware): the way back if the passkeys are lost, the password is never enough alone.

    Returns a subclass, the backend itself stays as it is. E.g. for a backend of the project:

        @passkey_replaces_password
        class MyAuthenticateWithEmail(juntagrico.util.auth.AuthenticateWithEmail):
            ...  # the project's own changes
    """
    if replaces_password(backend_class):
        return backend_class
    authenticate = backend_class.authenticate

    # wraps: Django passes the credentials only to backends that accept them, by the signature of the original
    @functools.wraps(authenticate)
    def wrapper(self, request, *args, **kwargs):
        user = authenticate(self, request, *args, **kwargs)
        # only after the backend checked the password: the message reveals nothing to anybody else,
        # and the time is the same for all accounts until then
        if user is not None and methods.password_refused(user):
            # the login page of juntagrico adds the technical contact to every error
            auth.set_login_error(request, _('Für dein Konto ist ein Passkey eingerichtet. Melde dich mit dem Passkey an.'))
            # not None: no other backend in AUTHENTICATION_BACKENDS must accept the password. django-axes counts it
            raise PermissionDenied
        return user

    wrapper.passkey_replaces_password = True
    return type(backend_class.__name__, (backend_class,), {
        'authenticate': wrapper,
        '__module__': backend_class.__module__,
        '__qualname__': backend_class.__qualname__,
        '__doc__': backend_class.__doc__,
    })


def replaces_password(backend_class):
    """The backend is decorated with passkey_replaces_password"""
    return getattr(getattr(backend_class, 'authenticate', None), 'passkey_replaces_password', False)


@passkey_replaces_password
class AuthenticateWithEmail(auth.AuthenticateWithEmail):
    """The backend of juntagrico (email or username), a passkey replaces the password"""


@passkey_replaces_password
class ModelBackend(backends.ModelBackend):
    """The backend of Django (username), a passkey replaces the password"""


class PasskeyBackend(WebAuthnBackend):
    """Login with a passkey, only for active members. Also keeps their sessions, deactivated members are logged out."""

    def user_can_authenticate(self, user):
        try:
            return super().user_can_authenticate(user) and not user.member.inactive
        except Member.DoesNotExist:
            return False


def passkey_backend_path():
    """The PasskeyBackend in AUTHENTICATION_BACKENDS, for a login without authenticate(), e.g. with a backup code"""
    for path in settings.AUTHENTICATION_BACKENDS:
        backend = import_string(path)
        if isinstance(backend, type) and issubclass(backend, PasskeyBackend):
            return path
    return PASSKEY_BACKEND
