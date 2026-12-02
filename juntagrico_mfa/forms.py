from django import forms
from django.contrib.auth.forms import SetPasswordForm
from django.utils.translation import gettext_lazy as _
from juntagrico.util.auth import JuntagricoPasswordResetForm

from juntagrico_mfa import attempts, mailer, methods


THROTTLED = _('Bitte warte einen Moment vor dem nächsten Versuch.')


class CodeForm(forms.Form):
    code = forms.CharField(
        label=_('Code'),
        max_length=20,
        widget=forms.TextInput(attrs={'autocomplete': 'one-time-code', 'autofocus': True, 'class': 'form-control'}),
    )


class BackupCodesConfirmForm(forms.Form):
    saved = forms.BooleanField(
        label=_('Ich habe die Backup-Codes an einem sicheren Ort gespeichert.'),
        required=True,
    )


class MfaPasswordResetForm(JuntagricoPasswordResetForm):
    """
    Accounts whose passkey replaces the password and that have no backup codes can't reset their password:
    they get an email to contact the administration instead of the reset link.
    The page after the request looks the same for all addresses: it does not reveal which accounts have a passkey.
    """

    def get_users(self, email, locked=False):
        return (user for user in super().get_users(email) if self.locked(user) == locked)

    @staticmethod
    def locked(user):
        return methods.password_replaced(user) and not methods.has_backup_codes(user)

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        for user in self.get_users(self.cleaned_data['email'], locked=True):
            mailer.password_reset_locked(user.member)


class MfaSetPasswordForm(SetPasswordForm):
    """
    Reset of the password with the link sent by email.
    If a passkey replaces the password, a backup code is needed too: the reset by email alone does not log in.
    """

    def __init__(self, user, *args, request=None, **kwargs):
        super().__init__(user, *args, **kwargs)
        self.request = request
        self.backup_device = None
        if methods.password_replaced(user):
            self.fields['backup_code'] = forms.CharField(
                label=_('Backup-Code'),
                max_length=20,
                widget=forms.TextInput(attrs={'autocomplete': 'one-time-code'}),
            )

    def clean_backup_code(self):
        code = self.cleaned_data['backup_code']
        if attempts.is_locked(self.request, self.user):
            raise forms.ValidationError(_('Zu viele falsche Versuche. Bitte versuche es später nochmals.'))
        device = methods.backup_code_device(self.user)
        if device is not None and not device.verify_is_allowed()[0]:
            raise forms.ValidationError(THROTTLED)
        if device is None or not device.verify_token(code):
            attempts.failed(self.request, self.user)
            raise forms.ValidationError(_('Dieser Backup-Code ist ungültig oder wurde schon verwendet.'))
        self.backup_device = device
        return code
