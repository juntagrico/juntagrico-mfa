"""
Password reset of juntagrico, with the rules of the passkeys. Included before juntagrico.urls, with the same URLs.
"""
from django.contrib import messages
from django.contrib.auth import login as auth_login, views as auth_views
from django.shortcuts import redirect
from django.utils.translation import gettext as _
from django_otp import login as otp_login
from juntagrico.config import Config

from juntagrico_mfa import backends, mailer, reauth
from juntagrico_mfa.forms import MfaPasswordResetForm, MfaSetPasswordForm
from juntagrico_mfa.models import BackupCodeDevice


class PasswordResetView(auth_views.PasswordResetView):
    template_name = 'registration/password_reset_form_cust.html'
    form_class = MfaPasswordResetForm

    @property
    def email_template_name(self):
        return Config.emails('password')

    @property
    def from_email(self):
        return Config.contacts('technical')


class PasswordResetConfirmView(auth_views.PasswordResetConfirmView):
    template_name = 'juntagrico_mfa/password_reset_confirm.html'
    form_class = MfaSetPasswordForm

    def get_form_kwargs(self):
        return {**super().get_form_kwargs(), 'request': self.request}

    def form_valid(self, form):
        response = super().form_valid(form)
        if form.device is not None:
            # new password and a second factor: logged in and verified, e.g. to add a new passkey
            auth_login(self.request, form.user, backend=backends.passkey_backend_path())
            otp_login(self.request, form.device)
            reauth.mark(self.request)
            if isinstance(form.device, BackupCodeDevice):
                mailer.security_notice(form.user.member, 'backup_code_used')
                messages.success(self.request, _(
                    'Dein neues Passwort ist gesetzt. Richte jetzt einen neuen Passkey ein '
                    'und lösche Passkeys, auf die du keinen Zugriff mehr hast.'
                ))
                return redirect('mfa')
            messages.success(self.request, _('Dein neues Passwort ist gesetzt.'))
            return redirect('home')
        return response
