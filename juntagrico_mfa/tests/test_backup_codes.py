from unittest import skipIf, skipUnless
from unittest.mock import patch

from django.apps import apps
from django.test import override_settings
from django.urls import reverse

from juntagrico_mfa.models import BackupCode, BackupCodeDevice, normalize_code
from juntagrico_mfa.views.manage import PENDING_CODES_KEY

from . import MfaTestCase, mfa_settings


class BackupCodeDeviceTests(MfaTestCase):
    def test_hashed(self):
        codes = self.create_backup_codes(self.member, count=10)
        device = BackupCodeDevice.objects.get(user=self.member.user)
        stored = set(BackupCode.objects.filter(device=device).values_list('code_hash', flat=True))
        self.assertEqual(len(stored), 10)
        for code in codes:
            self.assertNotIn(normalize_code(code), stored)
            self.assertNotIn(code, stored)
            self.assertIn(device.hash(code), stored)

    def test_single_use(self):
        codes = self.create_backup_codes(self.member)
        device = BackupCodeDevice.objects.get(user=self.member.user)
        self.assertTrue(device.verify_token(codes[0]))
        self.assertEqual(device.remaining, 2)
        device.throttle_reset()
        self.assertFalse(device.verify_token(codes[0]))

    def test_input_format(self):
        codes = self.create_backup_codes(self.member)
        device = BackupCodeDevice.objects.get(user=self.member.user)
        self.assertTrue(device.verify_token(' ' + codes[0].upper().replace('-', ' ') + ' '))

    def test_new_codes_replace_old(self):
        old = self.create_backup_codes(self.member)
        device = BackupCodeDevice.objects.get(user=self.member.user)
        device.set_codes(['abcde-fghjk'])
        self.assertEqual(device.remaining, 1)
        self.assertFalse(device.verify_token(old[0]))


class BackupCodePageTests(MfaTestCase):
    def test_requires_method(self):
        # backup codes are the fallback of the other methods
        self.assertRedirects(self.assertGet(reverse('mfa-backup-codes'), code=302), reverse('mfa'),
                             fetch_redirect_response=False)

    def test_generate_and_confirm(self):
        self.create_passkey(self.member)
        self.assertGet(reverse('mfa-backup-codes'))
        self.client.post(reverse('mfa-backup-codes'), {'action': 'generate'})
        pending = self.client.session[PENDING_CODES_KEY]
        self.assertEqual(len(pending), 10)
        response = self.client.get(reverse('mfa-backup-codes'))
        for code in pending:
            self.assertContains(response, code)
        # not saved before the confirmation
        self.assertFalse(BackupCodeDevice.objects.filter(user=self.member.user).exists())
        response = self.client.post(reverse('mfa-backup-codes'), {'action': 'confirm'})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(BackupCodeDevice.objects.filter(user=self.member.user).exists())
        response = self.client.post(reverse('mfa-backup-codes'), {'action': 'confirm', 'saved': 'on'})
        self.assertRedirects(response, reverse('mfa'), fetch_redirect_response=False)
        device = BackupCodeDevice.objects.get(user=self.member.user)
        self.assertEqual(device.remaining, 10)
        self.assertNotIn(PENDING_CODES_KEY, self.client.session)
        # shown only once
        response = self.client.get(reverse('mfa-backup-codes'))
        for code in pending:
            self.assertNotContains(response, code)
        self.assertContains(self.client.get(reverse('mfa')), 'Es bleiben noch 10 Codes')

    def test_cancel(self):
        self.create_passkey(self.member)
        self.assertGet(reverse('mfa-backup-codes'))
        self.client.post(reverse('mfa-backup-codes'), {'action': 'generate'})
        self.client.post(reverse('mfa-backup-codes'), {'action': 'cancel'})
        self.assertNotIn(PENDING_CODES_KEY, self.client.session)
        self.assertFalse(BackupCodeDevice.objects.filter(user=self.member.user).exists())

    def test_uses_with_totp(self):
        self.create_totp(self.member)
        response = self.assertGet(reverse('mfa-backup-codes'))
        self.assertContains(response, 'anstelle des Codes aus der Authenticator-App')
        self.assertNotContains(response, 'keinen Zugriff mehr auf deine Passkeys')

    def test_uses_with_passkey(self):
        self.create_passkey(self.member)
        response = self.assertGet(reverse('mfa-backup-codes'))
        self.assertNotContains(response, 'anstelle des Codes aus der Authenticator-App')
        self.assertContains(response, 'keinen Zugriff mehr auf deine Passkeys')
        self.assertContains(response, 'Beim Zurücksetzen des Passworts')
        # also while the new codes are shown
        self.client.post(reverse('mfa-backup-codes'), {'action': 'generate'})
        self.assertContains(self.client.get(reverse('mfa-backup-codes')), 'keinen Zugriff mehr auf deine Passkeys')

    @mfa_settings({'passkey_replaces_password': False})
    def test_uses_on_staging(self):
        self.create_passkey(self.member)
        response = self.assertGet(reverse('mfa-backup-codes'))
        self.assertNotContains(response, 'keinen Zugriff mehr auf deine Passkeys')
        self.assertContains(response, 'nach deinem Passwort')

    @mfa_settings({'backup_codes': False})
    def test_disabled(self):
        self.create_passkey(self.member)
        self.assertGet(reverse('mfa-backup-codes'), code=404)
        self.assertNotContains(self.assertGet(reverse('mfa')), 'Backup-Codes')

    @mfa_settings({'backup_code_count': 5})
    def test_count(self):
        self.create_passkey(self.member)
        self.assertGet(reverse('mfa-backup-codes'))
        self.client.post(reverse('mfa-backup-codes'), {'action': 'generate'})
        self.assertEqual(len(self.client.session[PENDING_CODES_KEY]), 5)


class BackupCodeVerifyTests(MfaTestCase):
    def test_verify_after_totp_login(self):
        self.create_totp(self.member)
        codes = self.create_backup_codes(self.member)
        self.password_login(self.member)
        self.assertContains(self.client.get(reverse('mfa-verify')), 'oder einen Backup-Code')
        response = self.verify(codes[1])
        self.assertRedirects(response, reverse('home'), fetch_redirect_response=False)
        self.assertTrue(self.is_verified())
        self.assertContains(self.client.get(reverse('home')), 'Es bleiben noch 2 Codes')


@skipUnless(apps.is_installed('axes'), 'django-axes is not installed')
@override_settings(AXES_FAILURE_LIMIT=3)
class AxesTests(MfaTestCase):
    """Wrong codes count as failed logins"""

    def wrong_code(self):
        self.verify('wrong-code')
        BackupCodeDevice.objects.filter(user=self.member.user).update(throttling_failure_count=0)

    def test_lockout(self):
        self.create_passkey(self.member)
        codes = self.create_backup_codes(self.member)
        self.password_login(self.member)
        self.wrong_code()
        self.wrong_code()
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))
        response = self.verify('wrong-code')
        # locked: logged out
        self.assertIsNone(self.logged_in_user_id())
        self.assertNotEqual(response.status_code, 200)
        # also the right password and code don't work any more
        self.password_login(self.member)
        self.assertIsNone(self.logged_in_user_id())
        self.assertEqual(BackupCode.objects.filter(device__user=self.member.user).count(), len(codes))

    def test_locked_explained_once(self):
        # the login page of juntagrico shows no messages: the explanation must not appear after the next login
        device = self.create_totp(self.member)
        self.password_login(self.member)
        with patch('juntagrico_mfa.attempts.is_locked', return_value=True):
            response = self.client.post(reverse('mfa-verify'), {'code': '123456'}, follow=True)
        self.assertContains(response, 'Zu viele falsche Versuche')
        self.assertIsNone(self.logged_in_user_id())
        self.password_login(self.member)
        response = self.client.post(reverse('mfa-verify'), {'code': self.totp_code(device)}, follow=True)
        self.assertNotContains(response, 'Zu viele falsche Versuche')

    def test_lockout_on_reset(self):
        from django.contrib.auth.tokens import default_token_generator
        from django.utils.encoding import force_bytes
        from django.utils.http import urlsafe_base64_encode
        self.create_passkey(self.member)
        self.create_backup_codes(self.member)
        url = reverse('password_reset_confirm', args=[
            urlsafe_base64_encode(force_bytes(self.member.user.pk)), default_token_generator.make_token(self.member.user)
        ])
        url = self.client.get(url, follow=True).redirect_chain[-1][0]
        for _ in range(3):
            self.client.post(url, {'new_password1': 'New-Pass-2026-x', 'new_password2': 'New-Pass-2026-x',
                                   'backup_code': 'wrong-code'})
            BackupCodeDevice.objects.filter(user=self.member.user).update(throttling_failure_count=0)
        response = self.client.post(url, {'new_password1': 'New-Pass-2026-x', 'new_password2': 'New-Pass-2026-x',
                                          'backup_code': 'wrong-code'})
        self.assertContains(response, 'Zu viele falsche Versuche')


class AdminTests(MfaTestCase):
    def test_admin(self):
        # administrators see how many codes are left, never the codes, and can delete them
        codes = self.create_backup_codes(self.member)
        device = BackupCodeDevice.objects.get(user=self.member.user)
        response = self.assertGet(reverse('admin:juntagrico_mfa_backupcodedevice_changelist'), member=self.admin)
        self.assertContains(response, self.member.user.username)
        response = self.assertGet(reverse('admin:juntagrico_mfa_backupcodedevice_change', args=[device.pk]),
                                  member=self.admin)
        for code in codes:
            self.assertNotContains(response, code)
            self.assertNotContains(response, device.hash(code))
        self.assertGet(reverse('admin:juntagrico_mfa_backupcodedevice_add'), member=self.admin, code=403)
        self.assertGet(reverse('admin:juntagrico_mfa_backupcodedevice_delete', args=[device.pk]), member=self.admin)
        self.assertGet(reverse('admin:otp_totp_totpdevice_changelist'), member=self.admin)


@skipIf(apps.is_installed('axes'), 'django-axes is installed')
class WithoutAxesTests(MfaTestCase):
    """Without django-axes, django-otp makes wrong codes wait longer, nothing locks the account"""

    def test_wrong_codes(self):
        self.create_passkey(self.member)
        codes = self.create_backup_codes(self.member)
        self.password_login(self.member)
        for _ in range(10):
            self.verify('wrong-code')
            BackupCodeDevice.objects.filter(user=self.member.user).update(throttling_failure_count=0)
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))
        self.verify(codes[0])
        self.assertTrue(self.is_verified())
