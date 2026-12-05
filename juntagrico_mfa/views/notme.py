"""
The link "Das war ich nicht" of the security emails: secures the account after a change the member did not make.
"""
from django.contrib.auth import logout
from django.shortcuts import render
from django.utils.translation import gettext as _
from django.views.decorators.cache import never_cache
from django_otp.plugins.otp_totp.models import TOTPDevice
from django_otp_webauthn.models import WebAuthnCredential
from juntagrico.config import Config
from juntagrico.entity.member import Member

from juntagrico_mfa import mailer, methods, notme, sessions
from juntagrico_mfa.models import BackupCodeDevice


@never_cache
def not_me(request, token):
    data = notme.load(token)
    member = Member.objects.filter(pk=data['member']).first() if data else None
    context = {'member': member, 'contact': Config.contacts('technical')}
    if member is None:
        return render(request, 'juntagrico_mfa/not_me.html', {**context, 'invalid': True})
    if request.method == 'POST':
        context['done'] = secure(member, data)
        mailer.not_me_report(member, data['event'], context['done'])
        if request.user.is_authenticated and request.user.pk == member.user_id:
            logout(request)
    return render(request, 'juntagrico_mfa/not_me.html', context)


def secure(member, data):
    """Ends all sessions and undoes the change, if possible. Returns what was done."""
    user = member.user
    done = []
    sessions.end_all(user)
    done.append(_('Alle Sitzungen beendet'))
    if data.get('totp') and TOTPDevice.objects.filter(user=user, pk=data['totp']).delete()[0]:
        done.append(_('Die neue Authenticator-App entfernt'))
    if data.get('passkey') and WebAuthnCredential.objects.filter(user=user, pk=data['passkey']).delete()[0]:
        done.append(_('Den neuen Passkey entfernt'))
    if data.get('backup_codes') and BackupCodeDevice.objects.filter(user=user).delete()[0]:
        done.append(_('Die neuen Backup-Codes gelöscht'))
    old_email = data.get('old_email')
    if old_email and member.email.lower() != old_email.lower():
        if Member.objects.filter(email__iexact=old_email).exclude(pk=member.pk).exists():
            done.append(_('E-Mail-Adresse nicht zurückgesetzt: {email} wird von einem anderen Konto verwendet').format(
                email=old_email))
        else:
            member.email = old_email
            # no notice to the address of the change
            member._juntagrico_mfa_skip_notice = True
            member.save()
            done.append(_('E-Mail-Adresse zurückgesetzt auf {email}').format(email=old_email))
    methods.remove_backup_codes_without_method(user)
    return done
