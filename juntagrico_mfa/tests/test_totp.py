from urllib.parse import parse_qs, unquote, urlparse

from django.urls import reverse
from django_otp.plugins.otp_totp.models import TOTPDevice
from juntagrico.config import Config

from juntagrico_mfa.models import BackupCodeDevice
from juntagrico_mfa.views.manage import PENDING_CODES_KEY, totp_url

from . import NEW_PASSWORD, NEW_PASSWORDS, MfaTestCase, mfa_settings


class TotpSetupTests(MfaTestCase):
    def test_setup(self):
        response = self.assertGet(reverse('mfa-totp-setup'))
        self.assertContains(response, '<svg')
        device = TOTPDevice.objects.get(user=self.member.user)
        self.assertFalse(device.confirmed)
        self.assertContains(response, response.context['secret'])
        # wrong code
        response = self.client.post(reverse('mfa-totp-setup'), {'code': '000000'})
        self.assertContains(response, 'Der Code stimmt nicht')
        device.refresh_from_db()
        self.assertFalse(device.confirmed)
        # right code: confirmed, verified, and backup codes are offered
        device.throttle_reset()
        response = self.client.post(reverse('mfa-totp-setup'), {'code': self.totp_code(device)})
        self.assertRedirects(response, reverse('mfa-backup-codes'), fetch_redirect_response=False)
        device.refresh_from_db()
        self.assertTrue(device.confirmed)
        self.assertTrue(self.is_verified())
        self.assertEqual(len(self.client.session[PENDING_CODES_KEY]), 10)

    def test_url(self):
        device = TOTPDevice.objects.create(user=self.member.user, confirmed=False)
        url = urlparse(totp_url(device, self.member.user))
        self.assertEqual(url.scheme, 'otpauth')
        self.assertEqual(unquote(url.path), f'/Juntagrico:{self.member.email}')
        params = parse_qs(url.query)
        self.assertEqual(params['issuer'], ['Juntagrico'])
        self.assertEqual(params['digits'], ['6'])

    @mfa_settings({'totp_issuer': 'Gemüse: Kooperative'})
    def test_issuer(self):
        device = TOTPDevice.objects.create(user=self.member.user, confirmed=False)
        params = parse_qs(urlparse(totp_url(device, self.member.user)).query)
        self.assertEqual(params['issuer'], ['Gemüse Kooperative'])

    def test_delete(self):
        self.create_totp(self.member)
        self.create_backup_codes(self.member)
        # the last method: back to the password, with a new one
        self.assertPost(reverse('mfa-totp-delete'), code=200)
        self.assertTrue(TOTPDevice.objects.filter(user=self.member.user).exists())
        self.assertPost(reverse('mfa-totp-delete'), NEW_PASSWORDS, code=302)
        self.assertFalse(TOTPDevice.objects.filter(user=self.member.user).exists())
        self.member.user.refresh_from_db()
        self.assertTrue(self.member.user.check_password(NEW_PASSWORD))
        # backup codes are removed with the last method
        self.assertFalse(BackupCodeDevice.objects.filter(user=self.member.user).exists())

    def test_delete_keeps_backup_codes_with_passkey(self):
        self.create_totp(self.member)
        self.create_passkey(self.member)
        self.create_backup_codes(self.member)
        self.assertPost(reverse('mfa-totp-delete'), code=302)
        self.assertTrue(BackupCodeDevice.objects.filter(user=self.member.user).exists())

    def test_no_setup_while_impersonating(self):
        self.login(self.admin)
        self.client.get(reverse('impersonate-start', args=[self.member.user.pk]))
        self.assertRedirects(self.client.get(reverse('mfa-totp-setup')), reverse('mfa'), fetch_redirect_response=False)
        self.assertFalse(TOTPDevice.objects.filter(user=self.member.user).exists())

    @mfa_settings({'totp': False})
    def test_disabled(self):
        self.assertGet(reverse('mfa-totp-setup'), code=404)
        self.assertNotContains(self.assertGet(reverse('mfa')), 'Authenticator-App')
        # existing devices are ignored
        self.create_totp(self.member)
        self.password_login(self.member)
        self.assertEqual(self.client.get(reverse('home')).status_code, 200)


class TotpVerifyTests(MfaTestCase):
    def test_verify(self):
        device = self.create_totp(self.member)
        self.password_login(self.member)
        response = self.client.get(reverse('mfa-verify'))
        self.assertContains(response, 'Gib den Code aus deiner Authenticator-App ein')
        self.assertNotContains(response, 'passkey-verification-button')
        # what is needed, and the contact for members that lost everything: they can't reach the other pages
        self.assertContains(response, 'Für die Anmeldung braucht es zwingend')
        self.assertContains(response, f'wende dich an {Config.contacts("technical")}')
        response = self.verify(self.totp_code(device), next_url='/my/profile')
        self.assertRedirects(response, '/my/profile', fetch_redirect_response=False)
        self.assertTrue(self.is_verified())

    def test_wrong_code(self):
        self.create_totp(self.member)
        self.password_login(self.member)
        response = self.verify('000000')
        self.assertContains(response, 'Der Code stimmt nicht')
        self.assertFalse(self.is_verified())
        # django-otp waits after a wrong code
        response = self.verify('000000')
        self.assertContains(response, 'Bitte warte einen Moment')

    def test_admin_requires_verification(self):
        self.create_totp(self.admin)
        self.password_login(self.admin, url='admin:login')
        response = self.client.get(reverse('admin:index'))
        self.assertRedirects(response, reverse('mfa-verify') + '?next=%2Fadmin%2F', fetch_redirect_response=False)

    def test_open_redirect(self):
        device = self.create_totp(self.member)
        self.password_login(self.member)
        response = self.verify(self.totp_code(device), next_url='https://example.org/')
        self.assertRedirects(response, reverse('home'), fetch_redirect_response=False)

    def test_logout_allowed(self):
        self.create_totp(self.member)
        self.password_login(self.member)
        self.assertContains(self.client.get(reverse('mfa-verify')), f'action="{reverse("logout")}"')
        self.client.post(reverse('logout'))
        self.assertIsNone(self.logged_in_user_id())
