from django.utils.translation import gettext_lazy as _
from juntagrico.config import Config
from juntagrico.mailer import EmailBuilder


def password_reset_locked(member):
    EmailBuilder(
        member,
        _('Neues Passwort angefordert'),
        'juntagrico_mfa/mails/password_reset_locked.txt',
        {'contact': Config.contacts('for_members')},
        'technical',
    ).send()
