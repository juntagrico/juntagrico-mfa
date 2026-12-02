from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from juntagrico.config import Config
from juntagrico.mailer import EmailBuilder

from juntagrico_mfa import conf

SECURITY_EVENTS = {
    'totp_added': _('Eine Authenticator-App wurde für dein Konto eingerichtet.'),
    'totp_removed': _('Die Authenticator-App wurde von deinem Konto entfernt.'),
    'passkey_added': _('Ein Passkey wurde zu deinem Konto hinzugefügt.'),
    'passkey_removed': _('Ein Passkey wurde von deinem Konto gelöscht.'),
    'backup_codes_created': _('Für dein Konto wurden neue Backup-Codes erstellt. Die bisherigen sind ungültig.'),
    'backup_code_used': _('Jemand hat sich mit einem deiner Backup-Codes angemeldet.'),
}


def password_reset_locked(member):
    EmailBuilder(
        member,
        _('Neues Passwort angefordert'),
        'juntagrico_mfa/mails/password_reset_locked.txt',
        {'contact': Config.contacts('technical')},
        'technical',
    ).send()


def security_notice(member, event, name=''):
    """Tells the member about a change of the login, in case somebody else did it"""
    if not conf.get('security_emails'):
        return
    EmailBuilder(
        member,
        _('Änderung an deiner Anmeldung'),
        'juntagrico_mfa/mails/security_notice.txt',
        {
            'event': SECURITY_EVENTS[event],
            'name': name,
            'time': timezone.localtime(),
            'contact': Config.contacts('technical'),
        },
        'technical',
    ).send()
