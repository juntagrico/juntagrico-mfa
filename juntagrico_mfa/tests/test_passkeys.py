import json
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec
from django.contrib.auth.models import User
from django.core import mail
from django.test import RequestFactory, SimpleTestCase, override_settings
from django.urls import reverse
from django_otp_webauthn.models import WebAuthnCredential
from juntagrico.entity.member import Member

from juntagrico_mfa.backends import PasskeyBackend
from juntagrico_mfa.checks import check_backends, check_middleware
from juntagrico_mfa.helpers import PasskeyHelper
from juntagrico_mfa.passkey_names import default_name

from . import PASSWORD, MfaTestCase, SoftAuthenticator, b64encode, mfa_settings


class PasskeyLoginTests(MfaTestCase):
    def test_login_page(self):
        response = self.client.get(reverse('login'))
        self.assertContains(response, 'id="passkey-verification-placeholder"')
        self.assertContains(response, 'id="passkey-verification-button"')
        self.assertContains(response, 'otp_webauthn_auth.js')
        # the passkeys are offered in the email field
        self.assertContains(response, 'autocomplete="username webauthn"')
        self.assertContains(response, '"autocompleteLoginFieldSelector": "input[name=\'username\']"')

    def test_begin_authentication(self):
        response = self.client.post(reverse('otp_webauthn:credential-authentication-begin'))
        self.assertEqual(response.status_code, 200)
        options = response.json()
        self.assertEqual(options['rpId'], 'localhost')
        self.assertTrue(options['challenge'])
        # discoverable passkeys: no list of accounts for anonymous visitors
        self.assertEqual(options.get('allowCredentials', []), [])

    def test_login(self):
        passkey = self.create_passkey(self.member)
        response = self.passkey_login(passkey, next_url='/my/profile')
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json()['redirect_url'], '/my/profile')
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))
        # a passkey counts as two factors
        self.assertTrue(self.is_verified())
        self.assertEqual(self.client.get(reverse('home')).status_code, 200)
        # no redirect to other sites
        response = self.passkey_login(passkey, next_url='https://example.org/')
        self.assertEqual(response.json()['redirect_url'], '/')

    def test_login_without_state(self):
        # the challenge of the begin request is required: no replay of old responses
        passkey = self.create_passkey(self.member)
        with patch.object(PasskeyHelper, 'authenticate_complete', return_value=passkey):
            response = self.client.post(
                reverse('otp_webauthn:credential-authentication-complete'), data='{}', content_type='application/json'
            )
        self.assertEqual(response.status_code, 400)
        self.assertIsNone(self.logged_in_user_id())

    def test_inactive_member(self):
        passkey = self.create_passkey(self.inactive_member)
        response = self.passkey_login(passkey)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()['code'], 'user_disabled')
        self.assertIsNone(self.logged_in_user_id())

    def test_user_without_member(self):
        user = User.objects.create_user('without_member')
        passkey = WebAuthnCredential.objects.create(
            user=user, credential_id=b'without-member', public_key=b'public-key', sign_count=0
        )
        response = self.passkey_login(passkey)
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(self.logged_in_user_id())

    def test_unconfirmed_email(self):
        passkey = self.create_passkey(self.member)
        Member.objects.filter(pk=self.member.pk).update(confirmed=False)
        response = self.passkey_login(WebAuthnCredential.objects.get(pk=passkey.pk))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()['code'], 'mail_unconfirmed')
        self.assertIsNone(self.logged_in_user_id())
        # like the login with password: the confirmation is sent again
        self.assertEqual(len(mail.outbox), 1)

    def test_second_factor_only_with_own_passkey(self):
        # after the password, the passkey of another account does not verify
        self.create_backup_codes(self.member)
        self.create_passkey(self.member)
        other = self.create_passkey(self.member2)
        self.password_login(self.member)
        response = self.passkey_login(other, logout=False)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()['code'], 'other_account')
        self.assertFalse(self.is_verified())

    def test_second_factor_with_passkey(self):
        self.create_backup_codes(self.member)
        passkey = self.create_passkey(self.member)
        self.password_login(self.member)
        self.assertFalse(self.is_verified())
        response = self.passkey_login(passkey, logout=False)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertTrue(self.is_verified())

    @mfa_settings({'passkey': False})
    def test_disabled(self):
        response = self.client.get(reverse('login'))
        self.assertNotContains(response, 'passkey')
        self.assertContains(response, 'autocomplete="username"')
        response = self.client.post(reverse('otp_webauthn:credential-authentication-begin'))
        self.assertEqual(response.status_code, 404)
        # password login works for accounts with passkeys, e.g. after disabling them
        self.create_passkey(self.member)
        self.password_login(self.member)
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))


class PasskeyBackendTests(MfaTestCase):
    """The login view rejects these accounts before, the backend also does for any other use of authenticate"""

    def test_active_member(self):
        self.assertTrue(PasskeyBackend().user_can_authenticate(self.member.user))

    def test_inactive_member(self):
        self.assertFalse(PasskeyBackend().user_can_authenticate(self.inactive_member.user))

    def test_inactive_user(self):
        self.member.user.is_active = False
        self.assertFalse(PasskeyBackend().user_can_authenticate(self.member.user))

    def test_user_without_member(self):
        user = User.objects.create_user('without_member')
        self.assertFalse(PasskeyBackend().user_can_authenticate(user))

    def test_passkey(self):
        request = RequestFactory().post('/')
        passkey = self.create_passkey(self.member)
        self.assertEqual(PasskeyBackend().authenticate(request, webauthn_credential=passkey), self.member.user)
        inactive = self.create_passkey(self.inactive_member)
        self.assertIsNone(PasskeyBackend().authenticate(request, webauthn_credential=inactive))
        self.assertIsNone(PasskeyBackend().authenticate(request, username=self.member.email, password=PASSWORD))

    def test_session(self):
        self.assertEqual(PasskeyBackend().get_user(self.member.user.pk), self.member.user)
        # members that were deactivated are logged out
        self.assertIsNone(PasskeyBackend().get_user(self.inactive_member.user.pk))


class PasskeyManagementTests(MfaTestCase):
    def begin_registration(self):
        return self.client.post(reverse('otp_webauthn:credential-registration-begin'))

    def test_register_requires_login(self):
        self.assertEqual(self.begin_registration().status_code, 403)

    def test_register(self):
        self.login(self.member)
        response = self.begin_registration()
        self.assertEqual(response.status_code, 200, response.content)
        options = response.json()
        # the passkey managers show email and name of the member
        self.assertEqual(options['user']['name'], self.member.email)
        self.assertEqual(options['user']['displayName'], f'{self.member.first_name} {self.member.last_name}')
        self.assertEqual(options['rp'], {'id': 'localhost', 'name': 'juntagrico-mfa'})

        def register_complete(helper, user, state, data):
            return self.create_passkey(user.member)

        with patch.object(PasskeyHelper, 'register_complete', register_complete):
            response = self.client.post(
                reverse('otp_webauthn:credential-registration-complete'), data='{}', content_type='application/json'
            )
        self.assertEqual(response.status_code, 200, response.content)
        self.assertTrue(WebAuthnCredential.objects.filter(user=self.member.user).exists())

    def test_no_registration_while_impersonating(self):
        # the passkey of the impersonator would log in to the account of the impersonated member
        self.login(self.admin)
        self.client.get(reverse('impersonate-start', args=[self.member.user.pk]))
        response = self.begin_registration()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()['code'], 'impersonating')
        response = self.client.get(reverse('mfa'))
        self.assertNotContains(response, 'id="passkey-register-button"')

    def test_list(self):
        self.create_passkey(self.member, name='Laptop')
        self.create_passkey(self.member2, name='Other phone')
        response = self.assertGet(reverse('mfa'))
        self.assertContains(response, 'Laptop')
        self.assertNotContains(response, 'Other phone')
        # only the passkeys are set up: no authenticator app, no backup codes
        self.assertContains(response, 'mfa-set-up', count=1)
        self.assertContains(response, 'id="passkey-register-button"')
        self.assertContains(response, 'otp_webauthn_register.js')
        self.assertContains(response, 'nicht mehr nur mit deinem Passwort')
        # how to add passkeys on other devices without the password
        self.assertContains(response, 'scanne den QR-Code')

    def test_delete(self):
        own = self.create_passkey(self.member)
        self.create_passkey(self.member, name='Spare')
        other = self.create_passkey(self.member2)
        # only own passkeys
        self.assertPost(reverse('mfa-passkey-delete', args=[other.pk]), code=404)
        self.assertTrue(WebAuthnCredential.objects.filter(pk=other.pk).exists())
        # confirmation page first
        self.assertContains(self.assertGet(reverse('mfa-passkey-delete', args=[own.pk])), 'Test passkey')
        self.assertTrue(WebAuthnCredential.objects.filter(pk=own.pk).exists())
        self.assertPost(reverse('mfa-passkey-delete', args=[own.pk]), code=302)
        self.assertFalse(WebAuthnCredential.objects.filter(pk=own.pk).exists())

    def test_add_after_confirmation(self):
        # without a fresh confirmation, the button asks for it first, and returns to the passkeys
        self.create_totp(self.member)
        self.login(self.member, fresh=False)
        response = self.client.get(reverse('mfa'))
        self.assertNotContains(response, 'id="passkey-register-button"')
        self.assertContains(response, f'href="{reverse("mfa-confirm")}?next={reverse("mfa")}%23passkeys"')
        self.assertContains(response, 'Passkey hinzufügen')

    def test_confirmation_returns_to_passkeys(self):
        # passkey only: no form on the confirmation page, the script takes the field "next"
        self.create_passkey(self.member)
        self.login(self.member, fresh=False)
        response = self.client.get(reverse('mfa-confirm'), {'next': '/my/mfa/#passkeys'})
        self.assertContains(response, '<input type="hidden" name="next" value="/my/mfa/#passkeys">', html=True)

    def test_rename(self):
        own = self.create_passkey(self.member, name='')
        other = self.create_passkey(self.member2)
        self.login(self.member)
        # without a name: the passkey manager, if known
        WebAuthnCredential.objects.filter(pk=own.pk).update(aaguid='ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4')
        self.assertContains(self.client.get(reverse('mfa')), 'Google Passwortmanager')
        self.assertContains(self.client.get(reverse('mfa-passkey-rename', args=[own.pk])), 'Google Passwortmanager')
        self.assertContains(self.client.post(reverse('mfa-passkey-rename', args=[own.pk]), {'name': ' '}),
                            'text-danger')
        self.assertRedirects(self.client.post(reverse('mfa-passkey-rename', args=[own.pk]), {'name': 'Laptop'}),
                             reverse('mfa'), fetch_redirect_response=False)
        own.refresh_from_db()
        self.assertEqual(own.name, 'Laptop')
        # only own passkeys
        self.assertEqual(self.client.post(reverse('mfa-passkey-rename', args=[other.pk]), {'name': 'x'}).status_code,
                         404)

    def test_no_rename_while_impersonating(self):
        passkey = self.create_passkey(self.member)
        self.login(self.admin)
        self.client.get(reverse('impersonate-start', args=[self.member.user.pk]))
        self.client.post(reverse('mfa-passkey-rename', args=[passkey.pk]), {'name': 'Renamed'})
        passkey.refresh_from_db()
        self.assertEqual(passkey.name, 'Test passkey')

    def test_no_delete_while_impersonating(self):
        passkey = self.create_passkey(self.member)
        self.login(self.admin)
        self.client.get(reverse('impersonate-start', args=[self.member.user.pk]))
        self.client.post(reverse('mfa-passkey-delete', args=[passkey.pk]))
        self.assertTrue(WebAuthnCredential.objects.filter(pk=passkey.pk).exists())

    def test_admin(self):
        # administrators can delete passkeys, e.g. if a member lost them
        passkey = self.create_passkey(self.member, name='Lost phone')
        response = self.assertGet(reverse('admin:django_otp_webauthn_webauthncredential_changelist'), member=self.admin)
        self.assertContains(response, 'Lost phone')
        self.assertGet(reverse('admin:django_otp_webauthn_webauthncredential_delete', args=[passkey.pk]),
                       member=self.admin)
        # members without permission can not see them
        self.assertGet(reverse('admin:django_otp_webauthn_webauthncredential_changelist'), member=self.member2,
                       code=302)


FIREFOX_WINDOWS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0'


class PasskeyNameTests(SimpleTestCase):
    def test_passkey_manager_and_device(self):
        android = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) ' \
                  'Chrome/131.0.0.0 Mobile Safari/537.36'
        self.assertEqual(default_name('ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4', android), 'Google Passwortmanager (Android)')
        self.assertEqual(default_name('bada5566-a7aa-401f-bd96-45619a55120d', ''), '1Password')

    def test_browser(self):
        zeros = '00000000-0000-0000-0000-000000000000'
        iphone = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) ' \
                 'Version/18.1 Mobile/15E148 Safari/604.1'
        edge = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) ' \
               'Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0'
        self.assertEqual(default_name(zeros, iphone), 'Safari auf iPhone')
        self.assertEqual(default_name(zeros, edge), 'Edge auf macOS')
        self.assertEqual(default_name(zeros, FIREFOX_WINDOWS), 'Firefox auf Windows')
        self.assertEqual(default_name('', None), 'Passkey')

    def test_unique(self):
        self.assertEqual(default_name('', None, {'Passkey'}), 'Passkey 2')
        self.assertEqual(default_name('', None, {'Passkey', 'Passkey 2'}), 'Passkey 3')
        long_name = 'x' * 64
        with patch('juntagrico_mfa.passkey_names.provider', return_value=long_name):
            self.assertEqual(default_name('', None, {long_name}), 'x' * 62 + ' 2')


class PasskeyCeremonyTests(MfaTestCase):
    """Registration and login with real signed WebAuthn responses, without replacing the verification"""

    def post_json(self, url_name, data=None):
        return self.client.post(reverse(url_name), data=json.dumps(data or {}), content_type='application/json')

    def register(self, authenticator):
        options = self.post_json('otp_webauthn:credential-registration-begin').json()
        return self.client.post(reverse('otp_webauthn:credential-registration-complete'),
                                data=json.dumps(authenticator.create(options)), content_type='application/json',
                                headers={'user-agent': FIREFOX_WINDOWS})

    def sign_in(self, authenticator):
        options = self.post_json('otp_webauthn:credential-authentication-begin').json()
        return self.post_json('otp_webauthn:credential-authentication-complete', authenticator.get(options))

    def test_register_and_login(self):
        authenticator = SoftAuthenticator()
        self.login(self.member)
        response = self.register(authenticator)
        self.assertEqual(response.status_code, 200, response.content)
        passkey = WebAuthnCredential.objects.get(user=self.member.user)
        self.assertEqual(bytes(passkey.credential_id), authenticator.credential_id)
        # no AAGUID (zeros): named after the browser
        self.assertEqual(passkey.name, 'Firefox auf Windows')

        self.client.logout()
        response = self.sign_in(authenticator)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(self.logged_in_user_id(), str(self.member.user.pk))
        passkey.refresh_from_db()
        self.assertEqual(passkey.sign_count, 1)
        self.assertIsNotNone(passkey.last_used_at)
        # the password alone does not work any more: the passkey confirms it
        self.password_login(self.member)
        self.assertFalse(self.is_verified())
        self.assertEqual(self.client.get(reverse('home')).status_code, 302)

    def test_forged_signature(self):
        authenticator = SoftAuthenticator()
        self.login(self.member)
        self.register(authenticator)
        self.client.logout()
        # another key with the same credential id
        authenticator.key = ec.generate_private_key(ec.SECP256R1())
        response = self.sign_in(authenticator)
        self.assertNotEqual(response.status_code, 200)
        self.assertIsNone(self.logged_in_user_id())

    def test_other_origin(self):
        # a phishing site can not use the passkey
        authenticator = SoftAuthenticator()
        self.login(self.member)
        self.register(authenticator)
        self.client.logout()
        authenticator.origin = 'https://phishing.example.org'
        response = self.sign_in(authenticator)
        self.assertNotEqual(response.status_code, 200)
        self.assertIsNone(self.logged_in_user_id())

    def test_unknown_passkey(self):
        authenticator = SoftAuthenticator()
        authenticator.user_handle = b64encode(b'unknown')
        response = self.sign_in(authenticator)
        self.assertEqual(response.status_code, 404)
        self.assertIsNone(self.logged_in_user_id())


class CheckTests(SimpleTestCase):
    """A wrong configuration would let the password through, or no passkey: manage.py check tells"""

    PASSKEY = 'juntagrico_mfa.backends.PasskeyBackend'
    MIDDLEWARE = [
        'django.contrib.sessions.middleware.SessionMiddleware',
        'django.contrib.auth.middleware.AuthenticationMiddleware',
        'django_otp.middleware.OTPMiddleware',
        'impersonate.middleware.ImpersonateMiddleware',
        'juntagrico_mfa.middleware.MfaMiddleware',
        'juntagrico.middleware.RequirePasswordChangeMiddleware',
    ]

    @staticmethod
    def backend_ids(backends, mfa=None):
        with override_settings(AUTHENTICATION_BACKENDS=backends, JUNTAGRICO_MFA=mfa or {}):
            return [message.id for message in check_backends(None)]

    @staticmethod
    def middleware_ids(middleware, mfa=None):
        with override_settings(MIDDLEWARE=middleware, JUNTAGRICO_MFA=mfa or {}):
            return [message.id for message in check_middleware(None)]

    def test_backends(self):
        self.assertEqual(self.backend_ids(['axes.backends.AxesStandaloneBackend', self.PASSKEY,
                                           'juntagrico.util.auth.AuthenticateWithEmail']), [])
        # the password backends stay as they are
        self.assertEqual(self.backend_ids([self.PASSKEY, 'django.contrib.auth.backends.ModelBackend']), [])

    def test_passkey_backend_missing(self):
        backend = 'juntagrico.util.auth.AuthenticateWithEmail'
        self.assertEqual(self.backend_ids([backend]), ['juntagrico_mfa.E001'])
        # without inactive members
        self.assertEqual(self.backend_ids(['django_otp_webauthn.backends.WebAuthnBackend', backend]),
                         ['juntagrico_mfa.E001'])
        self.assertEqual(self.backend_ids([backend], {'passkey': False}), [])

    def test_middleware(self):
        self.assertEqual(self.middleware_ids(self.MIDDLEWARE), [])
        # impersonate and juntagrico's are optional
        self.assertEqual(self.middleware_ids(self.MIDDLEWARE[:3] + self.MIDDLEWARE[4:5]), [])

    def test_middleware_missing(self):
        without = [path for path in self.MIDDLEWARE if 'MfaMiddleware' not in path]
        self.assertEqual(self.middleware_ids(without), ['juntagrico_mfa.E002'])
        self.assertEqual(self.middleware_ids(without, {'totp': False, 'passkey': False}), [])

    def test_otp_middleware_missing(self):
        without = [path for path in self.MIDDLEWARE if 'OTPMiddleware' not in path]
        self.assertEqual(self.middleware_ids(without), ['juntagrico_mfa.E003'])

    def test_middleware_order(self):
        first = ['juntagrico_mfa.middleware.MfaMiddleware'] + [
            path for path in self.MIDDLEWARE if 'MfaMiddleware' not in path]
        self.assertEqual(self.middleware_ids(first), ['juntagrico_mfa.E004'] * 2)
        last = [path for path in self.MIDDLEWARE if 'MfaMiddleware' not in path] + [
            'juntagrico_mfa.middleware.MfaMiddleware']
        self.assertEqual(self.middleware_ids(last), ['juntagrico_mfa.E004'])
