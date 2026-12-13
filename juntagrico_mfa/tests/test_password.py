from django.contrib.auth.tokens import default_token_generator
from django.core import mail
from django.test import override_settings
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode
from django_otp_webauthn.models import WebAuthnCredential

from juntagrico_mfa.models import BackupCode, BackupCodeDevice

from . import PASSWORD, MfaTestCase, mfa_settings

NEW_PASSWORD = 'New-Mfa-Test-Password-2026'
CONTACTS = {'technical': 'it@example.org', 'for_members': 'members@example.org'}


class PasswordLockTests(MfaTestCase):
    """A passkey replaces the password: never alone, only with a second factor"""

    def test_password_login_without_methods(self):
        self.password_login(self.member)
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))

    @override_settings(CONTACTS=CONTACTS)
    def test_no_password_login_with_passkey(self):
        self.create_passkey(self.member)
        response = self.password_login(self.member)
        self.assertIsNone(self.logged_in_user_id())
        self.assertContains(response, 'Für dein Konto ist ein Passkey eingerichtet')
        # the IT contact
        self.assertContains(response, 'it@example.org')
        self.assertNotContains(response, 'members@example.org')

    def test_wrong_password_does_not_reveal_passkey(self):
        self.create_passkey(self.member)
        response = self.password_login(self.member, password='wrong')
        self.assertNotContains(response, 'Passkey eingerichtet')
        self.assertContains(response, 'Sorry, das ist kein gültiges Login')

    def test_no_admin_login_with_passkey(self):
        self.create_passkey(self.admin)
        self.password_login(self.admin, url='admin:login')
        self.assertIsNone(self.logged_in_user_id())

    def test_totp_keeps_password(self):
        # the authenticator app is a second factor after the password
        self.create_totp(self.member)
        self.password_login(self.member)
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))
        self.assertFalse(self.is_verified())
        response = self.client.get(reverse('home'))
        self.assertRedirects(response, reverse('mfa-verify') + '?next=%2F', fetch_redirect_response=False)

    @mfa_settings({'passkey_replaces_password': False})
    def test_password_login_on_staging(self):
        # e.g. on staging: passkeys in addition to the password, to test and debug efficiently
        self.create_passkey(self.member)
        self.password_login(self.member)
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))
        self.assertEqual(self.client.get(reverse('home')).status_code, 200)


class RecoveryLoginTests(MfaTestCase):
    """Lost passkeys: password and a second factor (authenticator app or backup code)"""

    def test_password_and_totp(self):
        self.create_passkey(self.member)
        device = self.create_totp(self.member)
        self.password_login(self.member)
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))
        self.assertFalse(self.is_verified())
        response = self.client.get(reverse('home'))
        self.assertRedirects(response, reverse('mfa-verify') + '?next=%2F', fetch_redirect_response=False)
        response = self.client.get(reverse('mfa-verify'))
        self.assertContains(response, 'Gib den Code aus deiner Authenticator-App ein')
        self.verify(self.totp_code(device))
        self.assertTrue(self.is_verified())
        self.assertEqual(self.client.get(reverse('home')).status_code, 200)

    def test_password_and_totp_or_backup_code(self):
        self.create_passkey(self.member)
        self.create_totp(self.member)
        codes = self.create_backup_codes(self.member)
        self.password_login(self.member)
        response = self.client.get(reverse('mfa-verify'))
        self.assertContains(response, 'Gib den Code aus deiner Authenticator-App oder einen Backup-Code ein')
        self.verify(codes[0])
        self.assertTrue(self.is_verified())

    def test_refused_when_backup_codes_are_used_up(self):
        self.create_passkey(self.member)
        codes = self.create_backup_codes(self.member, count=1)
        self.password_login(self.member)
        self.verify(codes[0])
        self.assertTrue(self.is_verified())
        # no second factor left: the password alone is refused again
        response = self.password_login(self.member)
        self.assertIsNone(self.logged_in_user_id())
        self.assertContains(response, 'Für dein Konto ist ein Passkey eingerichtet')

    def test_password_and_backup_code(self):
        self.create_passkey(self.member)
        codes = self.create_backup_codes(self.member)
        self.password_login(self.member, next_url='/my/profile')
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))
        self.assertFalse(self.is_verified())
        # no access before the code
        response = self.client.get(reverse('home'))
        self.assertRedirects(response, reverse('mfa-verify') + '?next=%2F', fetch_redirect_response=False)
        response = self.client.get(reverse('mfa-verify'))
        self.assertContains(response, 'Gib einen deiner Backup-Codes ein')
        response = self.verify(codes[0], next_url='/my/profile')
        self.assertRedirects(response, '/my/profile', fetch_redirect_response=False)
        self.assertTrue(self.is_verified())
        self.assertEqual(self.client.get(reverse('mfa')).status_code, 200)


class PasswordResetTests(MfaTestCase):
    def reset_link(self, member):
        return reverse('password_reset_confirm', args=[
            urlsafe_base64_encode(force_bytes(member.user.pk)), default_token_generator.make_token(member.user)
        ])

    def request_reset(self, member):
        self.client.logout()
        mail.outbox = []
        return self.client.post(reverse('password_reset'), {'email': member.email}, follow=True)

    def open_reset_link(self, member):
        self.client.logout()
        response = self.client.get(self.reset_link(member), follow=True)  # redirects to the url with set-password
        return response, response.redirect_chain[-1][0]

    def test_reset_without_methods(self):
        self.create_passkey(self.member2)  # only the methods of the account count
        self.request_reset(self.member)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn('/accounts/reset/', mail.outbox[0].body)
        response, url = self.open_reset_link(self.member)
        self.assertNotContains(response, 'name="code"')
        self.client.post(url, {'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD})
        self.member.user.refresh_from_db()
        self.assertTrue(self.member.user.check_password(NEW_PASSWORD))

    @override_settings(CONTACTS=CONTACTS)
    def test_no_reset_with_passkey_only(self):
        self.create_passkey(self.member)
        with_passkey = self.request_reset(self.member)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, [self.member.email])
        self.assertNotIn('/accounts/reset/', mail.outbox[0].body)
        self.assertIn('Passkey', mail.outbox[0].body)
        self.assertIn('it@example.org', mail.outbox[0].body)
        self.assertNotIn('members@example.org', mail.outbox[0].body)
        # the page does not reveal whether an account has a passkey
        without_passkey = self.request_reset(self.member2)
        self.assertEqual(with_passkey.redirect_chain, without_passkey.redirect_chain)
        self.assertEqual(with_passkey.content, without_passkey.content)

    def test_reset_with_passkey_and_backup_code(self):
        self.create_passkey(self.member)
        codes = self.create_backup_codes(self.member)
        self.request_reset(self.member)
        self.assertIn('/accounts/reset/', mail.outbox[0].body)
        response, url = self.open_reset_link(self.member)
        self.assertContains(response, 'name="code"')
        # the email alone is not enough
        response = self.client.post(url, {'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD})
        self.assertEqual(response.status_code, 200)
        response = self.client.post(url, {
            'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD, 'code': 'wrong-code'})
        self.assertContains(response, 'Dieser Backup-Code ist ungültig')
        self.member.user.refresh_from_db()
        self.assertTrue(self.member.user.check_password(PASSWORD))
        # django-otp waits after a wrong code
        response = self.client.post(url, {
            'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD, 'code': codes[0]})
        self.assertContains(response, 'Bitte warte einen Moment')
        BackupCodeDevice.objects.get(user=self.member.user).throttle_reset()
        # with a backup code: new password, logged in and verified, to add a new passkey
        response = self.client.post(url, {
            'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD, 'code': codes[0]})
        self.assertRedirects(response, reverse('mfa'), fetch_redirect_response=False)
        self.member.user.refresh_from_db()
        self.assertTrue(self.member.user.check_password(NEW_PASSWORD))
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))
        self.assertTrue(self.is_verified())
        self.assertEqual(BackupCode.objects.filter(device__user=self.member.user).count(), len(codes) - 1)

    def test_reset_with_passkey_and_totp(self):
        self.create_passkey(self.member)
        device = self.create_totp(self.member)
        self.request_reset(self.member)
        self.assertIn('/accounts/reset/', mail.outbox[0].body)
        response, url = self.open_reset_link(self.member)
        self.assertContains(response, 'name="code"')
        self.assertContains(response, 'Code aus deiner Authenticator-App oder einen Backup-Code ein. Danach bist du angemeldet.')
        # the email alone is not enough
        response = self.client.post(url, {'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD})
        self.assertEqual(response.status_code, 200)
        response = self.client.post(url, {
            'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD, 'code': '000000x'})
        self.assertContains(response, 'Der Code stimmt nicht')
        self.member.user.refresh_from_db()
        self.assertTrue(self.member.user.check_password(PASSWORD))
        device.throttle_reset()
        mail.outbox = []
        response = self.client.post(url, {
            'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD, 'code': self.totp_code(device)})
        self.assertRedirects(response, reverse('home'), fetch_redirect_response=False)
        self.member.user.refresh_from_db()
        self.assertTrue(self.member.user.check_password(NEW_PASSWORD))
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))
        self.assertTrue(self.is_verified())
        # no backup code used: no security email about it
        self.assertEqual(mail.outbox, [])

    def test_reset_with_passkey_totp_and_backup_code(self):
        self.create_passkey(self.member)
        self.create_totp(self.member)
        codes = self.create_backup_codes(self.member)
        self.request_reset(self.member)
        response, url = self.open_reset_link(self.member)
        response = self.client.post(url, {'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD, 'code': codes[0]})
        # a backup code: probably lost passkeys
        self.assertRedirects(response, reverse('mfa'), fetch_redirect_response=False)
        self.assertTrue(self.is_verified())

    def test_reset_link_requested_before_passkey(self):
        url = self.reset_link(self.member)
        self.create_passkey(self.member)
        self.client.logout()
        response = self.client.get(url, follow=True)
        set_password_url = response.redirect_chain[-1][0]
        self.client.post(set_password_url, {'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD})
        self.member.user.refresh_from_db()
        self.assertTrue(self.member.user.check_password(PASSWORD))

    def test_reset_with_totp(self):
        # the authenticator app is still needed after the reset
        self.create_totp(self.member)
        self.request_reset(self.member)
        response, url = self.open_reset_link(self.member)
        self.assertNotContains(response, 'name="code"')
        self.client.post(url, {'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD})
        self.password_login(self.member, password=NEW_PASSWORD)
        self.assertFalse(self.is_verified())

    def test_reset_after_admin_deleted_passkeys(self):
        self.create_passkey(self.member)
        WebAuthnCredential.objects.filter(user=self.member.user).delete()
        self.request_reset(self.member)
        self.assertIn('/accounts/reset/', mail.outbox[0].body)

    @mfa_settings({'passkey_replaces_password': False})
    def test_reset_on_staging(self):
        passkey = self.create_passkey(self.member)
        self.request_reset(self.member)
        response, url = self.open_reset_link(self.member)
        self.client.post(url, {'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD})
        self.member.user.refresh_from_db()
        self.assertTrue(self.member.user.check_password(NEW_PASSWORD))
        self.assertTrue(WebAuthnCredential.objects.filter(pk=passkey.pk).exists())


class PasswordChangeTests(MfaTestCase):
    def test_change_keeps_passkeys(self):
        passkey = self.create_passkey(self.member)
        self.passkey_login(passkey)
        response = self.client.post(reverse('password'), {
            'old_password': PASSWORD, 'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD,
        })
        self.assertEqual(response.status_code, 302)
        self.member.user.refresh_from_db()
        self.assertTrue(self.member.user.check_password(NEW_PASSWORD))
        self.assertTrue(WebAuthnCredential.objects.filter(pk=passkey.pk).exists())
        self.assertTrue(self.is_verified())
        # the new password alone does not log in
        self.password_login(self.member, password=NEW_PASSWORD)
        self.assertIsNone(self.logged_in_user_id())

    def test_hint(self):
        self.assertNotContains(self.assertGet(reverse('profile')), 'mfa-password-hint')
        self.create_passkey(self.member)
        self.assertContains(self.assertGet(reverse('profile')), 'nicht mehr verwendet, solange du einen Passkey hast')
        self.create_backup_codes(self.member)
        self.assertContains(self.assertGet(reverse('profile')), 'nur noch zusammen mit einem Backup-Code')
        self.create_totp(self.member)
        self.assertContains(self.assertGet(reverse('profile')), 'Code aus deiner Authenticator-App')

    @mfa_settings({'passkey_replaces_password': False})
    def test_no_hint_on_staging(self):
        self.create_passkey(self.member)
        self.assertNotContains(self.assertGet(reverse('profile')), 'mfa-password-hint')
