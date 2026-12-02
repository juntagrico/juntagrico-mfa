from django.contrib.auth.models import User
from django.core.exceptions import PermissionDenied
from django.utils.html import escape
from django.utils.translation import gettext as _
from django_otp_webauthn.backends import WebAuthnBackend
from juntagrico.config import Config
from juntagrico.entity.member import Member
from juntagrico.util.auth import set_login_error

from juntagrico_mfa import methods


class PasskeyBackend(WebAuthnBackend):
    """
    1. Login with a passkey: like juntagrico.util.auth.AuthenticateWithEmail, only for active members.
    2. A passkey replaces the password: refuses the password of accounts with a passkey.
       With backup codes, the password still works, followed by a backup code: the way back if the passkeys are lost.

    Must be placed before juntagrico.util.auth.AuthenticateWithEmail in AUTHENTICATION_BACKENDS.
    It never logs anybody in with a password: it returns None to let the next backend check the password.
    """

    def authenticate(self, request, username=None, password=None, webauthn_credential=None, **kwargs):
        if webauthn_credential is not None:
            return super().authenticate(request, webauthn_credential=webauthn_credential, **kwargs)
        if username is not None and password is not None:
            self.check_password_allowed(request, username, password)
        return None

    @staticmethod
    def check_password_allowed(request, username, password):
        # like juntagrico.util.auth.AuthenticateWithEmail: the email of the member, or the username
        user = User.objects.filter(member__email__iexact=username).first() or User.objects.filter(
            username=username).first()
        if user is None:
            # as long as for existing accounts: the time must not reveal which accounts exist
            User().set_password(password)
            return
        # only explain after the password was checked: the message must not reveal anything about the account
        if not user.check_password(password):
            return
        if methods.password_replaced(user) and not methods.has_backup_codes(user):
            contact = escape(Config.contacts('technical'))
            set_login_error(request, _(
                'Für dein Konto ist ein Passkey eingerichtet. Melde dich mit dem Passkey an. '
                'Hast du keinen Zugriff mehr darauf, wende dich an {contact}.'
            ).format(contact=f'<a class="alert-link" href="mailto:{contact}">{contact}</a>'))
            raise PermissionDenied

    def user_can_authenticate(self, user):
        try:
            return super().user_can_authenticate(user) and not user.member.inactive
        except Member.DoesNotExist:
            return False
