from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from juntagrico.config import Config
from juntagrico.mailer import EmailBuilder

from juntagrico_mfa import conf, notme

SECURITY_EVENTS = {
    'totp_added': _('Eine Authenticator-App wurde für dein Konto eingerichtet.'),
    'totp_removed': _('Die Authenticator-App wurde von deinem Konto entfernt.'),
    'passkey_added': _('Ein Passkey wurde zu deinem Konto hinzugefügt.'),
    'passkey_removed': _('Ein Passkey wurde von deinem Konto gelöscht.'),
    'backup_codes_created': _('Für dein Konto wurden neue Backup-Codes erstellt. Die bisherigen sind ungültig.'),
    'backup_codes_removed': _('Die Backup-Codes deines Kontos wurden gelöscht.'),
    'backup_code_used': _('Jemand hat sich mit einem deiner Backup-Codes angemeldet.'),
    'mfa_disabled': _('Die Zwei-Faktor-Anmeldung wurde ausgeschaltet und ein neues Passwort gesetzt.'),
    'email_changed': _('Die E-Mail-Adresse deines Kontos wurde geändert.'),
    'mfa_reset': _(
        'Die Administration hat die Zwei-Faktor-Anmeldung deines Kontos zurückgesetzt: Passkeys, Authenticator-App '
        'und Backup-Codes sind entfernt. Du meldest dich wieder mit deinem Passwort an.'
    ),
}


def password_reset_locked(member):
    EmailBuilder(
        member,
        _('Neues Passwort angefordert'),
        'juntagrico_mfa/mails/password_reset_locked.txt',
        {'contact': Config.contacts('technical')},
        'technical',
    ).send()


def security_notice(member, event, name='', to=None, **target):
    """
    Tells the member about a change of the login, in case somebody else did it.
    to: another address than the one of the member. target: what the link "Das war ich nicht" undoes, see notme.
    """
    if not conf.get('security_emails'):
        return
    EmailBuilder(
        [(to, member)] if to else member,
        _('Änderung an deiner Anmeldung'),
        'juntagrico_mfa/mails/security_notice.txt',
        {
            'event': SECURITY_EVENTS[event],
            'name': name,
            'time': timezone.localtime(),
            'contact': Config.contacts('technical'),
            'not_me_url': notme.make_url(member, event, **target),
        },
        'technical',
    ).send()


def not_me_report(member, event, done):
    """Tells the technical contact that a member did not make a change"""
    EmailBuilder(
        [(Config.contacts('technical'), None)],
        _('Unbekannte Änderung an einer Anmeldung'),
        'juntagrico_mfa/mails/not_me_report.txt',
        {'member': member, 'event': SECURITY_EVENTS.get(event, event), 'done': done, 'time': timezone.localtime()},
        'technical',
    ).send()
