"""Fixes of the security review"""
import hashlib
from unittest.mock import patch

from django.contrib.auth import base_user
from django.contrib.auth.tokens import default_token_generator
from django.core import mail
from django.core.exceptions import PermissionDenied
from django.test import RequestFactory, override_settings
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode
from juntagrico.util.auth import AuthenticateWithEmail

from juntagrico_mfa.backends import MfaBackend
from juntagrico_mfa.models import BackupCode, BackupCodeDevice, normalize_code

from . import NEW_PASSWORDS, PASSWORD, MfaTestCase, mfa_settings

NEW_PASSWORD = 'New-Mfa-Test-Password-2026'


class ResetTypoTests(MfaTestCase):
    def test_typo_keeps_backup_code(self):
        self.create_passkey(self.member)
        codes = self.create_backup_codes(self.member)
        url = reverse('password_reset_confirm', args=[
            urlsafe_base64_encode(force_bytes(self.member.user.pk)), default_token_generator.make_token(self.member.user)
        ])
        url = self.client.get(url, follow=True).redirect_chain[-1][0]
        self.client.post(url, {'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD + 'typo',
                               'backup_code': codes[0]})
        self.assertEqual(BackupCodeDevice.objects.get(user=self.member.user).remaining, len(codes))
        # the same code works with the right passwords
        response = self.client.post(url, {'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD,
                                          'backup_code': codes[0]})
        self.assertRedirects(response, reverse('mfa'), fetch_redirect_response=False)


class UsernameLoginTests(MfaTestCase):
    def test_username_refused_with_passkey(self):
        self.create_passkey(self.member)
        response = self.client.post(reverse('login'), {'username': self.member.user.username, 'password': PASSWORD})
        self.assertIsNone(self.logged_in_user_id())
        self.assertContains(response, 'Für dein Konto ist ein Passkey eingerichtet')

    def test_username_without_passkey(self):
        self.client.post(reverse('login'), {'username': self.member.user.username, 'password': PASSWORD})
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))


class TimingTests(MfaTestCase):
    """
    The time must not reveal which accounts exist or have a passkey:
    MfaBackend hashes no password itself, the password backends (here AuthenticateWithEmail) take as long as without it.
    """

    @staticmethod
    def hashes(backend, username, password):
        request = RequestFactory().post('/')
        with patch.object(base_user, 'make_password', wraps=base_user.make_password) as make_password, \
                patch.object(base_user, 'check_password', wraps=base_user.check_password) as check_password:
            try:
                backend.authenticate(request, username=username, password=password)
            except PermissionDenied:
                pass
        return make_password.call_count + check_password.call_count

    def test_no_additional_hashes(self):
        self.create_passkey(self.member2)
        for username, password in [(self.member.email, PASSWORD), (self.member.email, 'wrong'),
                                   ('unknown@example.org', PASSWORD), (self.member2.email, PASSWORD)]:
            self.assertEqual(self.hashes(MfaBackend(), username, password),
                             self.hashes(AuthenticateWithEmail(), username, password), username)


class BackupCodeHashTests(MfaTestCase):
    def test_hmac_with_secret_key(self):
        codes = self.create_backup_codes(self.member)
        device = BackupCodeDevice.objects.get(user=self.member.user)
        plain_sha256 = hashlib.sha256(f'{device.salt}{normalize_code(codes[0])}'.encode()).hexdigest()
        self.assertFalse(BackupCode.objects.filter(code_hash=plain_sha256).exists())
        # another SECRET_KEY: the codes don't work, the database alone is not enough
        with override_settings(SECRET_KEY='another-secret-key'):
            self.assertFalse(device.verify_token(codes[0]))

    def test_secret_key_fallbacks(self):
        with override_settings(SECRET_KEY='old-secret-key'):
            codes = self.create_backup_codes(self.member)
        device = BackupCodeDevice.objects.get(user=self.member.user)
        with override_settings(SECRET_KEY='new-secret-key', SECRET_KEY_FALLBACKS=['old-secret-key']):
            self.assertTrue(device.verify_token(codes[0]))


class SecurityEmailTests(MfaTestCase):
    def assertNotice(self, text):
        notices = [m for m in mail.outbox if 'Änderung an deiner Anmeldung' in m.subject]
        self.assertEqual(len(notices), 1, [m.subject for m in mail.outbox])
        self.assertIn(text, notices[0].body)
        self.assertEqual(notices[0].to, [self.member.email])
        mail.outbox = []

    def test_totp(self):
        self.assertGet(reverse('mfa-totp-setup'))
        from django_otp.plugins.otp_totp.models import TOTPDevice
        device = TOTPDevice.objects.get(user=self.member.user)
        self.client.post(reverse('mfa-totp-setup'), {'code': self.totp_code(device)})
        self.assertNotice('Authenticator-App wurde für dein Konto eingerichtet')
        self.client.post(reverse('mfa-totp-delete'), NEW_PASSWORDS)
        # the last method
        self.assertNotice('Zwei-Faktor-Anmeldung wurde ausgeschaltet')

    def test_passkey_removed(self):
        passkey = self.create_passkey(self.member, name='Laptop')
        self.create_passkey(self.member, name='Phone')
        self.assertPost(reverse('mfa-passkey-delete', args=[passkey.pk]), code=302)
        self.assertNotice('Laptop')

    def test_passkey_added(self):
        from juntagrico_mfa.helpers import PasskeyHelper
        self.login(self.member)
        self.client.post(reverse('otp_webauthn:credential-registration-begin'))
        with patch.object(PasskeyHelper, 'register_complete',
                          lambda helper, user, state, data: self.create_passkey(user.member, name='Phone')):
            self.client.post(reverse('otp_webauthn:credential-registration-complete'), data='{}',
                             content_type='application/json')
        self.assertNotice('Ein Passkey wurde zu deinem Konto hinzugefügt. (Phone)')

    def test_backup_codes(self):
        self.create_passkey(self.member)
        self.assertGet(reverse('mfa-backup-codes'))
        self.client.post(reverse('mfa-backup-codes'), {'action': 'generate'})
        self.client.post(reverse('mfa-backup-codes'), {'action': 'confirm', 'saved': 'on'})
        self.assertNotice('neue Backup-Codes erstellt')

    def test_backup_code_used(self):
        self.create_passkey(self.member)
        codes = self.create_backup_codes(self.member)
        self.password_login(self.member)
        self.verify(codes[0])
        self.assertNotice('mit einem deiner Backup-Codes angemeldet')

    @mfa_settings({'security_emails': False})
    def test_disabled(self):
        passkey = self.create_passkey(self.member)
        self.assertPost(reverse('mfa-passkey-delete', args=[passkey.pk]), NEW_PASSWORDS, code=302)
        self.assertEqual(len(mail.outbox), 0)

    @override_settings(CONTACTS={'technical': 'it@example.org', 'for_members': 'members@example.org'})
    def test_contact(self):
        passkey = self.create_passkey(self.member)
        self.assertPost(reverse('mfa-passkey-delete', args=[passkey.pk]), NEW_PASSWORDS, code=302)
        self.assertIn('it@example.org', mail.outbox[0].body)

