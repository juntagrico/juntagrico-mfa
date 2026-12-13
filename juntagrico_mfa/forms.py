from django import forms
from django.contrib.auth.forms import SetPasswordForm
from django.utils.translation import gettext_lazy as _

from juntagrico_mfa import passkey_names


THROTTLED = _('Bitte warte einen Moment vor dem nächsten Versuch.')


class CodeForm(forms.Form):
    code = forms.CharField(
        label=_('Code'),
        max_length=20,
        widget=forms.TextInput(attrs={'autocomplete': 'one-time-code', 'autofocus': True, 'class': 'form-control'}),
    )


class PasskeyNameForm(forms.Form):
    name = forms.CharField(
        label=_('Name'),
        max_length=passkey_names.MAX_LENGTH,
        widget=forms.TextInput(attrs={'autofocus': True, 'class': 'form-control'}),
    )


class PasswordConfirmForm(forms.Form):
    password = forms.CharField(
        label=_('Passwort'),
        strip=False,
        widget=forms.PasswordInput(attrs={'autocomplete': 'current-password', 'autofocus': True,
                                          'class': 'form-control'}),
    )


class NewPasswordForm(SetPasswordForm):
    """Back to the password: the member sets a new one (the old one may be weak or forgotten)"""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs['class'] = 'form-control'


class BackupCodesConfirmForm(forms.Form):
    saved = forms.BooleanField(
        label=_('Ich habe die Backup-Codes an einem sicheren Ort gespeichert.'),
        required=True,
    )

