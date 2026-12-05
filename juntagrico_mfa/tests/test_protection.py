"""
Changes of the login: fresh confirmation, the last method, other sessions, the link "Das war ich nicht",
the email address.
"""
import re
import time
from unittest.mock import patch

from django.core import mail
from django.test import override_settings
from django.urls import reverse
from django_otp.plugins.otp_totp.models import TOTPDevice
from django_otp_webauthn.models import WebAuthnCredential
from juntagrico.entity.member import Member

from juntagrico_mfa import notme, reauth
from juntagrico_mfa.models import BackupCodeDevice

from . import NEW_PASSWORD, NEW_PASSWORDS, NOBODY, PASSWORD, MfaTestCase, mfa_settings


def confirm_url(next_url):
    return reverse('mfa-confirm') + '?next=' + next_url


class ConfirmationTests(MfaTestCase):
    def test_changes_need_confirmation(self):
        device = self.create_totp(self.member)
        passkey = self.create_passkey(self.member)
        self.login(self.member, fresh=False)
        for url in (reverse('mfa-backup-codes'), reverse('mfa-totp-delete'),
                    reverse('mfa-passkey-delete', args=[passkey.pk])):
            self.assertRedirects(self.client.get(url), confirm_url(url.replace('/', '%2F')),
                                 fetch_redirect_response=False)
        # a POST can not be repeated: back to the overview
        response = self.client.post(reverse('mfa-passkey-delete', args=[passkey.pk]))
        self.assertRedirects(response, confirm_url('%2Fmy%2Fmfa%2F'), fetch_redirect_response=False)
        self.assertTrue(WebAuthnCredential.objects.filter(pk=passkey.pk).exists())
        response = self.client.post(reverse('otp_webauthn:credential-registration-begin'))
        self.assertEqual(response.status_code, 403)
        # the overview asks for the confirmation and has no button to add passkeys
        response = self.client.get(reverse('mfa'))
        self.assertContains(response, 'mfa-confirm-needed')
        self.assertNotContains(response, 'passkey-register-button')
        # confirm with the authenticator app
        response = self.client.post(reverse('mfa-confirm'), {'code': self.totp_code(device),
                                                             'next': reverse('mfa-backup-codes')})
        self.assertRedirects(response, reverse('mfa-backup-codes'), fetch_redirect_response=False)
        self.assertGet(reverse('mfa-backup-codes'), member=self.member)
        self.assertEqual(self.client.get(reverse('mfa-backup-codes')).status_code, 200)

    def test_wrong_code(self):
        self.create_totp(self.member)
        self.login(self.member, fresh=False)
        response = self.client.post(reverse('mfa-confirm'), {'code': '000000'})
        self.assertContains(response, 'Der Code stimmt nicht')
        self.assertFalse(reauth.SESSION_KEY in self.client.session
                         and self.client.session[reauth.SESSION_KEY].get('factor'))

    def test_backup_code_does_not_confirm(self):
        self.create_passkey(self.member)
        codes = self.create_backup_codes(self.member)
        self.login(self.member, fresh=False)
        response = self.client.post(reverse('mfa-confirm'), {'code': codes[0]})
        # only the passkey: no code field
        self.assertNotContains(response, 'name="code"')
        self.assertEqual(BackupCodeDevice.objects.get(user=self.member.user).remaining, 3)
        self.assertEqual(self.client.get(reverse('mfa-backup-codes')).status_code, 302)

    def test_passkey_confirms(self):
        passkey = self.create_passkey(self.member)
        self.login(self.member, fresh=False)
        response = self.passkey_login(passkey, logout=False)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get(reverse('mfa-backup-codes')).status_code, 200)

    def test_password_without_method(self):
        self.login(self.member, fresh=False)
        self.assertRedirects(self.client.get(reverse('mfa-totp-setup')), confirm_url('%2Fmy%2Fmfa%2Fapp%2F'),
                             fetch_redirect_response=False)
        response = self.client.post(reverse('mfa-confirm'), {'password': 'wrong'})
        self.assertContains(response, 'Das Passwort stimmt nicht')
        self.client.post(reverse('mfa-confirm'), {'password': PASSWORD})
        self.assertEqual(self.client.get(reverse('mfa-totp-setup')).status_code, 200)

    def test_password_login_is_fresh_without_method(self):
        self.password_login(self.member)
        self.assertEqual(self.client.get(reverse('mfa-totp-setup')).status_code, 200)

    def test_password_alone_not_enough_with_method(self):
        self.create_totp(self.member)
        self.login(self.member)
        session = self.client.session
        session[reauth.SESSION_KEY] = {'at': time.time(), 'factor': False}
        session.save()
        self.assertEqual(self.client.get(reverse('mfa-backup-codes')).status_code, 302)

    def test_login_with_code_is_fresh(self):
        device = self.create_totp(self.member)
        self.password_login(self.member)
        self.verify(self.totp_code(device))
        self.assertEqual(self.client.get(reverse('mfa-backup-codes')).status_code, 200)

    @mfa_settings({'confirmation_timeout': 60})
    def test_expires(self):
        self.create_passkey(self.member)
        self.login(self.member)
        self.assertEqual(self.client.get(reverse('mfa-backup-codes')).status_code, 200)
        with patch('juntagrico_mfa.reauth.time.time', return_value=time.time() + 61):
            self.assertEqual(self.client.get(reverse('mfa-backup-codes')).status_code, 302)


class LastMethodTests(MfaTestCase):
    def test_other_methods_stay(self):
        passkey = self.create_passkey(self.member)
        self.create_passkey(self.member, name='Phone')
        response = self.assertGet(reverse('mfa-passkey-delete', args=[passkey.pk]))
        self.assertNotContains(response, 'new_password1')

    def test_last_passkey_of_passwordless_account(self):
        # the authenticator app stays, but the password is used again: a new one
        passkey = self.create_passkey(self.member)
        self.create_totp(self.member)
        response = self.assertGet(reverse('mfa-passkey-delete', args=[passkey.pk]))
        self.assertContains(response, 'Das ist dein letzter Passkey')
        self.assertContains(response, 'new_password1')
        response = self.client.post(reverse('mfa-passkey-delete', args=[passkey.pk]),
                                    {'new_password1': NEW_PASSWORD, 'new_password2': 'other'})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(WebAuthnCredential.objects.filter(pk=passkey.pk).exists())
        self.client.post(reverse('mfa-passkey-delete', args=[passkey.pk]), NEW_PASSWORDS)
        self.assertFalse(WebAuthnCredential.objects.filter(pk=passkey.pk).exists())
        self.assertTrue(TOTPDevice.objects.filter(user=self.member.user).exists())
        # still logged in
        self.assertEqual(self.client.get(reverse('mfa')).status_code, 200)

    @mfa_settings({'passkey_replaces_password': False})
    def test_last_passkey_with_password(self):
        passkey = self.create_passkey(self.member)
        self.create_totp(self.member)
        self.assertNotContains(self.assertGet(reverse('mfa-passkey-delete', args=[passkey.pk])), 'new_password1')

    def test_last_method(self):
        passkey = self.create_passkey(self.member)
        self.create_backup_codes(self.member)
        response = self.assertGet(reverse('mfa-passkey-delete', args=[passkey.pk]))
        self.assertContains(response, 'Das ist deine letzte Methode')
        self.client.post(reverse('mfa-passkey-delete', args=[passkey.pk]), NEW_PASSWORDS)
        self.assertFalse(WebAuthnCredential.objects.filter(user=self.member.user).exists())
        self.assertFalse(BackupCodeDevice.objects.filter(user=self.member.user).exists())
        # back to the password
        self.password_login(self.member, password=NEW_PASSWORD)
        self.assertEqual(self.client.get(reverse('home')).status_code, 200)

    @mfa_settings({'required_for': {**NOBODY, 'superusers': True}})
    def test_required_can_only_replace(self):
        passkey = self.create_passkey(self.admin)
        response = self.assertGet(reverse('mfa'), member=self.admin)
        self.assertContains(response, 'mfa-last-method')
        self.assertNotContains(response, reverse('mfa-passkey-delete', args=[passkey.pk]))
        self.client.post(reverse('mfa-passkey-delete', args=[passkey.pk]), NEW_PASSWORDS)
        self.assertTrue(WebAuthnCredential.objects.filter(pk=passkey.pk).exists())
        # with a new method, the old one can be removed
        self.create_passkey(self.admin, name='New')
        self.client.post(reverse('mfa-passkey-delete', args=[passkey.pk]))
        self.assertFalse(WebAuthnCredential.objects.filter(pk=passkey.pk).exists())


class SessionTests(MfaTestCase):
    def test_removal_ends_other_sessions(self):
        passkey = self.create_passkey(self.member)
        self.create_passkey(self.member, name='Phone')
        other = self.client_class()
        other.force_login(self.member.user, backend=self.BACKEND)
        self.assertEqual(other.get(reverse('home')).status_code, 302)  # verification
        # this session is verified with the removed passkey
        self.login(self.member)
        self.assertEqual(self.client.session['otp_device_id'], passkey.persistent_id)
        self.client.post(reverse('mfa-passkey-delete', args=[passkey.pk]))
        # this session stays, still verified
        self.assertEqual(self.client.get(reverse('mfa')).status_code, 200)
        response = other.get(reverse('home'))
        self.assertRedirects(response, reverse('login'), fetch_redirect_response=False)
        self.assertNotIn('_auth_user_id', other.session)

    def test_old_sessions_join(self):
        self.login(self.member)
        session = self.client.session
        session.pop('juntagrico_mfa_session_generation', None)
        session.save()
        self.assertEqual(self.client.get(reverse('home')).status_code, 200)


@override_settings(CONTACTS={'technical': 'it@example.org', 'for_members': 'members@example.org'})
class NotMeTests(MfaTestCase):
    def not_me_url(self):
        notices = [m for m in mail.outbox if 'Änderung an deiner Anmeldung' in m.subject]
        self.assertTrue(notices)
        return re.search(r'https?://[^/\s]+(/mfa/not-me/\S+/)', notices[-1].body).group(1)

    def add_passkey(self):
        from juntagrico_mfa.helpers import PasskeyHelper
        self.login(self.member)
        self.client.post(reverse('otp_webauthn:credential-registration-begin'))
        with patch.object(PasskeyHelper, 'register_complete',
                          lambda helper, user, state, data: self.create_passkey(user.member, name='Unknown')):
            self.client.post(reverse('otp_webauthn:credential-registration-complete'), data='{}',
                             content_type='application/json')
        return WebAuthnCredential.objects.get(name='Unknown')

    def test_passkey_added(self):
        passkey = self.add_passkey()
        url = self.not_me_url()
        mail.outbox = []
        # nothing happens without the button
        self.client.logout()
        self.assertContains(self.client.get(url), 'Konto sichern')
        self.assertTrue(WebAuthnCredential.objects.filter(pk=passkey.pk).exists())
        response = self.client.post(url)
        self.assertContains(response, 'Den neuen Passkey entfernt')
        self.assertFalse(WebAuthnCredential.objects.filter(pk=passkey.pk).exists())
        report = mail.outbox[-1]
        self.assertEqual(report.to, ['it@example.org'])
        self.assertIn(self.member.email, report.body)

    def test_ends_all_sessions(self):
        self.add_passkey()
        url = self.not_me_url()
        self.client.post(url)
        # the session of the change is logged out
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_ends_sessions_of_others(self):
        self.add_passkey()
        url = self.not_me_url()
        attacker = self.client
        self.client = self.client_class()
        self.client.post(url)
        self.assertRedirects(attacker.get(reverse('mfa')), reverse('login'), fetch_redirect_response=False)

    def test_backup_codes(self):
        self.create_passkey(self.member)
        self.login(self.member)
        self.client.post(reverse('mfa-backup-codes'), {'action': 'generate'})
        self.client.post(reverse('mfa-backup-codes'), {'action': 'confirm', 'saved': 'on'})
        self.client.post(self.not_me_url())
        self.assertFalse(BackupCodeDevice.objects.filter(user=self.member.user).exists())

    def test_invalid(self):
        self.assertContains(self.client.get(reverse('mfa-not-me', args=['invalid'])), 'ungültig oder abgelaufen')
        self.client.post(reverse('mfa-not-me', args=['invalid']))
        self.assertEqual(len(mail.outbox), 0)

    @mfa_settings({'not_me_days': 1})
    def test_expired(self):
        url = notme.make_url(self.member, 'passkey_added')
        with patch('django.core.signing.time.time', return_value=time.time() + 2 * 24 * 3600):
            self.assertContains(self.client.get(url), 'ungültig oder abgelaufen')


class EmailChangeTests(MfaTestCase):
    """Only admins change the email address of members: the old address gets a notice"""

    def change_email(self, email):
        member = Member.objects.get(pk=self.member.pk)
        member.email = email
        member.save()

    def test_without_method(self):
        self.change_email('new@example.org')
        self.assertEqual(len(mail.outbox), 0)

    def test_notice_to_old_address_and_undo(self):
        self.create_passkey(self.member)
        old_email = self.member.email
        self.change_email(old_email.upper())  # same address
        self.assertEqual(len(mail.outbox), 0)
        self.change_email('new@example.org')
        notice = mail.outbox[-1]
        self.assertEqual(notice.to, [old_email])
        self.assertIn('new@example.org', notice.body)
        url = re.search(r'https?://[^/\s]+(/mfa/not-me/\S+/)', notice.body).group(1)
        mail.outbox = []
        self.client.post(url)
        self.member.refresh_from_db()
        self.assertEqual(self.member.email, old_email)
        # no notice to the address of the change
        self.assertFalse([m for m in mail.outbox if 'new@example.org' in m.to])

    def test_undo_address_taken(self):
        self.create_passkey(self.member)
        old_email = self.member.email
        url = notme.make_url(self.member, 'email_changed', old_email=old_email)
        Member.objects.filter(pk=self.member.pk).update(email='new@example.org')
        Member.objects.filter(pk=self.member2.pk).update(email=old_email.upper())
        self.assertContains(self.client.post(url), 'nicht zurückgesetzt')
        self.member.refresh_from_db()
        self.assertEqual(self.member.email, 'new@example.org')
