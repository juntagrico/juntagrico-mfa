"""
The WebAuthn ceremonies of django-otp-webauthn, with the conditions of juntagrico.
"""
import json

from django.contrib import messages
from django.utils.translation import gettext_lazy as _
from django_otp_webauthn import exceptions, views
from juntagrico.config import Config
from juntagrico.entity.member import Member
from juntagrico.mailer import membernotification

from juntagrico_mfa import mailer, methods, reauth
from juntagrico_mfa.helpers import PasskeyHelper
from juntagrico_mfa.views import IMPERSONATING, is_impersonating


class PasskeysDisabled(exceptions.OTPWebAuthnApiError):
    status_code = 404
    default_detail = _('Passkeys sind nicht aktiviert.')
    default_code = 'passkeys_disabled'


class Impersonating(exceptions.OTPWebAuthnApiError):
    status_code = 403
    default_detail = IMPERSONATING
    default_code = 'impersonating'


class AccountInactive(exceptions.OTPWebAuthnApiError):
    status_code = 403
    default_detail = _('Dein Konto ist deaktiviert.')
    default_code = 'user_disabled'


class MailUnconfirmed(exceptions.OTPWebAuthnApiError):
    status_code = 403
    default_detail = _(
        'Deine Mail-Adresse ist nicht bestätigt. Bitte bestätige sie per Klick auf den Link in der E-Mail, '
        'die wir gerade verschickt haben (schaue auch im Spam-Ordner nach).'
    )
    default_code = 'mail_unconfirmed'


class OtherAccount(exceptions.OTPWebAuthnApiError):
    status_code = 403
    default_detail = _('Dieser Passkey gehört zu einem anderen Konto.')
    default_code = 'other_account'


class ConfirmationRequired(exceptions.OTPWebAuthnApiError):
    status_code = 403
    default_detail = _('Bitte bestätige zuerst, dass du es bist: lade die Seite neu.')
    default_code = 'confirmation_required'


class PasskeyMixin:
    def initial(self, request, *args, **kwargs):
        if not methods.enabled(methods.PASSKEY):
            raise PasskeysDisabled()
        super().initial(request, *args, **kwargs)

    def get_helper(self):
        return PasskeyHelper(request=self.request)


class RegistrationMixin(PasskeyMixin):
    def initial(self, request, *args, **kwargs):
        # before the checks of django-otp-webauthn: the impersonated user has no OTP attributes
        # and the passkey of the impersonator would log in to the account of the impersonated member
        if is_impersonating(request):
            raise Impersonating()
        if request.user.is_authenticated and not reauth.is_fresh(request):
            raise ConfirmationRequired()
        super().initial(request, *args, **kwargs)


class BeginCredentialRegistrationView(RegistrationMixin, views.BeginCredentialRegistrationView):
    pass


class CompleteCredentialRegistrationView(RegistrationMixin, views.CompleteCredentialRegistrationView):
    def post(self, *args, **kwargs):
        # errors are raised as exceptions: the response is the one of a new passkey
        response = super().post(*args, **kwargs)
        passkey = methods.passkeys(self.request.user).filter(pk=json.loads(response.content)['id']).first()
        # the new passkey confirms like a login with it, e.g. to create backup codes after the first method
        reauth.mark(self.request)
        mailer.security_notice(self.request.user.member, 'passkey_added', passkey.name if passkey else '',
                               passkey=passkey.pk if passkey else None)
        # shown after the reload of the page
        messages.success(self.request, _('Der Passkey ist eingerichtet.'))
        return response


class BeginCredentialAuthenticationView(PasskeyMixin, views.BeginCredentialAuthenticationView):
    pass


class CompleteCredentialAuthenticationView(PasskeyMixin, views.CompleteCredentialAuthenticationView):
    def complete_auth(self, device):
        super().complete_auth(device)
        # login or confirmation with the passkey
        reauth.mark(self.request)

    def check_device_usable(self, device):
        """Same conditions as for the login with password (juntagrico.util.auth.JuntagricoAuthenticationForm)"""
        super().check_device_usable(device)
        if self.request.user.is_authenticated and device.user_id != self.request.user.pk:
            # verification of the second factor after the password: only with a passkey of this account
            raise OtherAccount()
        try:
            member = device.user.member
        except Member.DoesNotExist as error:
            raise AccountInactive() from error
        if member.inactive:
            raise AccountInactive()
        if not member.confirmed and Config.enforce_mail_confirmation():
            membernotification.email_confirmation(member)
            raise MailUnconfirmed()
