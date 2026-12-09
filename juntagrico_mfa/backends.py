import inspect

from django.contrib.auth import load_backend
from django.core.exceptions import PermissionDenied
from django.utils.translation import gettext as _
from django_otp_webauthn.backends import WebAuthnBackend
from juntagrico.entity.member import Member
from juntagrico.util.auth import set_login_error

from juntagrico_mfa import conf, methods

PATH = 'juntagrico_mfa.backends.MfaBackend'


def password_backends():
    """The backends of the setting auth_backends: a passkey replaces them"""
    return [load_backend(path) for path in conf.get('auth_backends')]


class MfaBackend(WebAuthnBackend):
    """
    Replaces the password backends in AUTHENTICATION_BACKENDS, they go to the setting auth_backends:
    1. Login with a passkey, only for active members.
    2. Login with the password backends. A passkey replaces the password: if a backend accepts the password of an
       account with a passkey, the login is refused, with a message.
       With backup codes, the password still works, followed by a backup code: the way back if the passkeys are lost.
    3. Sessions and permissions: from the password backends, e.g. the groups of ModelBackend.

    Backends that stay in AUTHENTICATION_BACKENDS (e.g. with tokens) are not affected by the passkeys.
    """

    def authenticate(self, request, webauthn_credential=None, **credentials):
        if webauthn_credential is not None:
            return super().authenticate(request, webauthn_credential=webauthn_credential)
        for backend in password_backends():
            try:
                # like django.contrib.auth.authenticate: only backends that accept these credentials
                inspect.signature(backend.authenticate).bind(request, **credentials)
            except TypeError:
                continue
            # PermissionDenied of a backend stops the login, as in django.contrib.auth.authenticate
            user = backend.authenticate(request, **credentials)
            if user is None:
                continue
            # the password was checked: the message reveals nothing about the account to anybody else
            if methods.password_replaced(user) and not methods.has_backup_codes(user):
                # the login page of juntagrico adds the technical contact to every error
                set_login_error(request, _('Für dein Konto ist ein Passkey eingerichtet. Melde dich mit dem Passkey an.'))
                # not None: no other backend in AUTHENTICATION_BACKENDS must accept the password
                raise PermissionDenied
            return user
        return None

    def user_can_authenticate(self, user):
        """For the login with a passkey"""
        try:
            return super().user_can_authenticate(user) and not user.member.inactive
        except Member.DoesNotExist:
            return False

    def get_user(self, user_id):
        """The session continues as with the password backends, also after the login with a passkey"""
        for backend in password_backends():
            user = backend.get_user(user_id)
            if user is not None:
                break
        else:
            return super().get_user(user_id)
        member = getattr(user, 'member', None)
        return None if member is not None and member.inactive else user

    # permissions: from the password backends, as if they were in AUTHENTICATION_BACKENDS

    @staticmethod
    def permission_backends(name):
        return [backend for backend in password_backends() if hasattr(backend, name)]

    def get_user_permissions(self, user_obj, obj=None):
        backends = self.permission_backends('get_user_permissions')
        return set().union(*(backend.get_user_permissions(user_obj, obj) for backend in backends))

    def get_group_permissions(self, user_obj, obj=None):
        backends = self.permission_backends('get_group_permissions')
        return set().union(*(backend.get_group_permissions(user_obj, obj) for backend in backends))

    def get_all_permissions(self, user_obj, obj=None):
        backends = self.permission_backends('get_all_permissions')
        return set().union(*(backend.get_all_permissions(user_obj, obj) for backend in backends))

    def has_perm(self, user_obj, perm, obj=None):
        # PermissionDenied of a backend: no permission, as in django.contrib.auth.models
        return any(backend.has_perm(user_obj, perm, obj) for backend in self.permission_backends('has_perm'))

    def has_module_perms(self, user_obj, app_label):
        backends = self.permission_backends('has_module_perms')
        return any(backend.has_module_perms(user_obj, app_label) for backend in backends)

    def with_perm(self, perm, is_active=True, include_superusers=True, obj=None):
        backends = self.permission_backends('with_perm')
        if not backends:
            raise TypeError('No backend of the setting auth_backends supports with_perm.')
        return backends[0].with_perm(perm, is_active=is_active, include_superusers=include_superusers, obj=obj)
