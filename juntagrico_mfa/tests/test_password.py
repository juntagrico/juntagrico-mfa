from django.contrib.auth.tokens import default_token_generator
from django.core import mail
from django.test import override_settings
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode
from django_otp_webauthn.models import WebAuthnCredential
from juntagrico.util.auth import AuthenticateWithEmail

from juntagrico_mfa import backends, reauth
from juntagrico_mfa.models import BackupCode

from . import NOBODY, PASSWORD, MfaTestCase, mfa_settings

NEW_PASSWORD = 'New-Mfa-Test-Password-2026'


class PasswordLoginTests(MfaTestCase):
    """The password never alone once an account has a method: MfaMiddleware asks for the second factor"""

    def assertVerifyFirst(self):
        self.assertFalse(self.is_verified())
        response = self.client.get(reverse('home'))
        self.assertRedirects(response, reverse('mfa-verify') + '?next=%2F', fetch_redirect_response=False)

    def test_password_login_without_methods(self):
        self.password_login(self.member)
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))
        self.assertEqual(self.client.get(reverse('home')).status_code, 200)

    def test_password_and_passkey(self):
        passkey = self.create_passkey(self.member)
        self.password_login(self.member)
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))
        self.assertVerifyFirst()
        # no access to the pages, e.g. the profile or the admin
        for url in ['/my/profile', reverse('mfa'), reverse('admin:index')]:
            self.assertEqual(self.client.get(url).status_code, 302, url)
        # no code to enter: only the passkey
        response = self.client.get(reverse('mfa-verify'))
        self.assertContains(response, 'Bestätige die Anmeldung mit deinem Passkey')
        self.assertNotContains(response, 'Oder bestätige')
        self.assertNotContains(response, 'name="code"')
        response = self.passkey_login(passkey, logout=False)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertTrue(self.is_verified())
        self.assertEqual(self.client.get(reverse('home')).status_code, 200)

    def test_code_without_second_factor(self):
        # with only a passkey, a code verifies nothing
        self.create_passkey(self.member)
        self.password_login(self.member)
        self.verify('123456')
        self.assertFalse(self.is_verified())

    def test_admin_login_with_passkey(self):
        self.create_passkey(self.admin)
        self.password_login(self.admin, url='admin:login')
        self.assertVerifyFirst()
        self.assertEqual(self.client.get(reverse('admin:index')).status_code, 302)

    def test_password_and_totp(self):
        self.create_passkey(self.member)
        device = self.create_totp(self.member)
        self.password_login(self.member)
        self.assertVerifyFirst()
        response = self.client.get(reverse('mfa-verify'))
        self.assertContains(response, 'Gib den Code aus deiner Authenticator-App ein')
        self.assertContains(response, 'Oder bestätige mit deinem Passkey')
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

    def test_password_and_backup_code(self):
        self.create_passkey(self.member)
        codes = self.create_backup_codes(self.member)
        self.password_login(self.member, next_url='/my/profile')
        self.assertVerifyFirst()
        response = self.client.get(reverse('mfa-verify'))
        self.assertContains(response, 'Gib einen deiner Backup-Codes ein')
        response = self.verify(codes[0], next_url='/my/profile')
        self.assertRedirects(response, '/my/profile', fetch_redirect_response=False)
        self.assertTrue(self.is_verified())
        self.assertEqual(BackupCode.objects.filter(device__user=self.member.user).count(), len(codes) - 1)
        self.assertEqual(self.client.get(reverse('mfa')).status_code, 200)

    def test_passkey_when_backup_codes_are_used_up(self):
        self.create_passkey(self.member)
        codes = self.create_backup_codes(self.member, count=1)
        self.password_login(self.member)
        self.verify(codes[0])
        self.assertTrue(self.is_verified())
        # no code left: only the passkey confirms
        self.password_login(self.member)
        self.assertVerifyFirst()
        self.assertContains(self.client.get(reverse('mfa-verify')), 'Bestätige die Anmeldung mit deinem Passkey')

    @mfa_settings({'totp': False})
    def test_passkey_with_disabled_totp(self):
        self.create_passkey(self.member)
        self.create_totp(self.member)
        self.password_login(self.member)
        self.assertVerifyFirst()
        self.assertNotContains(self.client.get(reverse('mfa-verify')), 'name="code"')

    @mfa_settings({'passkey': False})
    def test_password_login_with_disabled_passkeys(self):
        # e.g. on staging with a copy of the database: the passkeys belong to the domain of production
        self.create_passkey(self.member)
        self.password_login(self.member)
        self.assertEqual(self.client.get(reverse('home')).status_code, 200)


class ProviderBackend(AuthenticateWithEmail):
    """As a login with a provider that asks for two factors"""
    is_2fa_equivalent = True


PROVIDER_BACKEND = f'{__name__}.ProviderBackend'


@override_settings(AUTHENTICATION_BACKENDS=[backends.PASSKEY_BACKEND, PROVIDER_BACKEND])
class TwoFactorBackendTests(MfaTestCase):
    """A backend with is_2fa_equivalent: no second factor after its login"""

    def provider_login(self, member):
        self.client.logout()
        self.assertTrue(self.client.login(username=member.email, password=PASSWORD))

    def test_flag(self):
        self.assertTrue(backends.is_2fa_equivalent(backends.PASSKEY_BACKEND))
        self.assertTrue(backends.is_2fa_equivalent(PROVIDER_BACKEND))
        self.assertFalse(backends.is_2fa_equivalent(self.BACKEND))
        self.assertFalse(backends.is_2fa_equivalent('juntagrico_mfa.tests.Missing'))
        self.assertFalse(backends.is_2fa_equivalent(None))

    def test_no_second_factor(self):
        self.create_passkey(self.member)
        self.create_totp(self.member)
        self.provider_login(self.member)
        self.assertEqual(self.client.get(reverse('home')).status_code, 200)
        response = self.client.get(reverse('mfa-verify'))
        self.assertRedirects(response, reverse('home'), fetch_redirect_response=False)
        # the login confirms changes of the login like a second factor
        self.assertTrue(self.client.session[reauth.SESSION_KEY]['factor'])

    @mfa_settings({'required_for': {**NOBODY, 'superusers': True}})
    def test_required_for(self):
        # the password still logs in to the account: a method of juntagrico is needed anyway
        self.provider_login(self.admin)
        response = self.client.get(reverse('home'))
        self.assertRedirects(response, reverse('mfa') + '?next=%2F', fetch_redirect_response=False)


class PasswordResetTests(MfaTestCase):
    """The reset of juntagrico: it does not log in, the second factor is still needed with the new password"""

    def request_reset(self, member):
        self.client.logout()
        mail.outbox = []
        return self.client.post(reverse('password_reset'), {'email': member.email}, follow=True)

    def reset(self, member):
        self.request_reset(member)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn('/accounts/reset/', mail.outbox[0].body)
        url = reverse('password_reset_confirm', args=[
            urlsafe_base64_encode(force_bytes(member.user.pk)), default_token_generator.make_token(member.user)
        ])
        response = self.client.get(url, follow=True)  # redirects to the url with set-password
        self.assertNotContains(response, 'name="code"')
        self.client.post(response.redirect_chain[-1][0], {'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD})
        self.assertIsNone(self.logged_in_user_id())
        member.user.refresh_from_db()
        self.assertTrue(member.user.check_password(NEW_PASSWORD))

    def test_reset_without_methods(self):
        self.reset(self.member)
        self.password_login(self.member, password=NEW_PASSWORD)
        self.assertEqual(self.client.get(reverse('home')).status_code, 200)

    def test_reset_with_passkey(self):
        passkey = self.create_passkey(self.member)
        self.reset(self.member)
        self.password_login(self.member, password=NEW_PASSWORD)
        self.assertFalse(self.is_verified())
        self.assertEqual(self.client.get(reverse('home')).status_code, 302)
        self.passkey_login(passkey, logout=False)
        self.assertTrue(self.is_verified())

    def test_reset_with_totp(self):
        self.create_totp(self.member)
        self.reset(self.member)
        self.password_login(self.member, password=NEW_PASSWORD)
        self.assertFalse(self.is_verified())
        self.assertEqual(self.client.get(reverse('home')).status_code, 302)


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
        self.assertFalse(self.is_verified())
        self.assertRedirects(self.client.get(reverse('home')), reverse('mfa-verify') + '?next=%2F',
                             fetch_redirect_response=False)
