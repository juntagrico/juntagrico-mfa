import hashlib
import time
import json
import os
from base64 import urlsafe_b64encode
from unittest.mock import patch

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.test import override_settings
from django.urls import reverse
from django.utils.encoding import force_bytes
from django_otp import DEVICE_ID_SESSION_KEY, devices_for_user
from django_otp.oath import totp
from django_otp.plugins.otp_totp.models import TOTPDevice
from django_otp_webauthn.models import WebAuthnCredential
from juntagrico.tests import JuntagricoTestCase

from juntagrico_mfa import reauth
from juntagrico_mfa.helpers import PasskeyHelper
from juntagrico_mfa.models import BackupCodeDevice, generate_code

PASSWORD = 'Mfa-Test-Password-2026'
NEW_PASSWORD = 'Mfa-New-Password-2026'
NEW_PASSWORDS = {'new_password1': NEW_PASSWORD, 'new_password2': NEW_PASSWORD}
NOBODY = {
    'superusers': False, 'staff': False, 'permissions': False, 'groups': [],
    'area_coordinators': False, 'depot_coordinators': False,
}


def mfa_settings(settings):
    """Settings of juntagrico-mfa for a test. Nobody must use a method, unless the test sets required_for."""
    return override_settings(JUNTAGRICO_MFA={'required_for': NOBODY, **settings})


class MfaTestCase(JuntagricoTestCase):
    """
    The WebAuthn ceremonies are signed by an authenticator in the browser. Most tests replace the verification of the
    signed data (PasskeyHelper.authenticate_complete and register_complete), see SoftAuthenticator for real ones.
    """

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        for member in (cls.member, cls.member2, cls.admin):
            member.confirmed = True
            member.save()
            member.user.set_password(PASSWORD)
            member.user.save()

    # methods

    @staticmethod
    def create_passkey(member, name='Test passkey'):
        return WebAuthnCredential.objects.create(
            user=member.user, name=name, credential_id=force_bytes(f'credential-{member.pk}-{name}'),
            public_key=b'public-key', sign_count=0,
        )

    @staticmethod
    def create_totp(member):
        return TOTPDevice.objects.create(user=member.user, name='App', confirmed=True)

    @staticmethod
    def totp_code(device):
        device.refresh_from_db()
        return str(totp(device.bin_key, device.step, device.t0, device.digits, device.drift)).zfill(device.digits)

    @staticmethod
    def create_backup_codes(member, count=3):
        codes = [generate_code() for _ in range(count)]
        device = BackupCodeDevice(user=member.user, name='Backup-Codes')
        device.set_codes(codes)
        return codes

    # login

    BACKEND = 'juntagrico.util.auth.AuthenticateWithEmail'

    def login(self, member, verified=True, fresh=True):
        """
        Log in like force_login (with the password backend of juntagrico, not the first one of the settings, e.g. axes).
        verified: with the second factor, fresh: confirmed for changes of the login.
        """
        self.client.force_login(member.user, backend=self.BACKEND)
        session = self.client.session
        if verified:
            device = next(devices_for_user(member.user), None)
            if device is not None:
                session[DEVICE_ID_SESSION_KEY] = device.persistent_id
        if fresh:
            session[reauth.SESSION_KEY] = {'at': time.time(), 'factor': verified}
        else:
            session.pop(reauth.SESSION_KEY, None)
        session.save()

    def assertGet(self, url, code=200, member=None, data=None):
        self.login(member or self.default_member)
        response = self.client.get(url, data)
        self.assertEqual(response.status_code, code, msg=f'url: {url}, data: {data}')
        return response

    def assertPost(self, url, data=None, code=200, member=None):
        self.login(member or self.default_member)
        response = self.client.post(url, data)
        self.assertEqual(response.status_code, code, msg=f'url: {url}, data: {data}')
        return response

    def password_login(self, member, url='login', password=PASSWORD, next_url=None):
        self.client.logout()
        data = {'username': member.email, 'password': password}
        if next_url:
            data['next'] = next_url
        return self.client.post(reverse(url), data)

    def logged_in_user_id(self):
        return self.client.session.get('_auth_user_id')

    def is_verified(self):
        return 'otp_device_id' in self.client.session

    def passkey_login(self, passkey, next_url='', logout=True):
        """Login with a passkey as the script of django-otp-webauthn does it"""
        if logout:
            self.client.logout()
        response = self.client.post(reverse('otp_webauthn:credential-authentication-begin'))
        self.assertEqual(response.status_code, 200, response.content)
        with patch.object(PasskeyHelper, 'authenticate_complete', return_value=passkey):
            url = reverse('otp_webauthn:credential-authentication-complete')
            if next_url:
                url += f'?next={next_url}'
            return self.client.post(url, data='{}', content_type='application/json')

    def verify(self, code, next_url=None):
        data = {'code': code}
        if next_url:
            data['next'] = next_url
        return self.client.post(reverse('mfa-verify'), data)


def b64encode(data):
    return urlsafe_b64encode(data).rstrip(b'=').decode()


class SoftAuthenticator:
    """
    Minimal platform authenticator with a P-256 key and attestation "none", as a browser with a passkey manager.
    Creates the signed responses that the script of django-otp-webauthn sends to the server.
    """
    origin = 'http://localhost:8000'

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.user_handle = None
        self.sign_count = 0

    def client_data(self, ceremony, challenge):
        return json.dumps({
            'type': ceremony, 'challenge': challenge, 'origin': self.origin, 'crossOrigin': False,
        }).encode()

    def auth_data(self, rp_id, flags, attested=b''):
        return hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + self.sign_count.to_bytes(4, 'big') + attested

    def create(self, options):
        self.user_handle = options['user']['id']
        numbers = self.key.public_key().public_numbers()
        cose_key = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, 'big'), -3: numbers.y.to_bytes(32, 'big')})
        attested = bytes(16) + len(self.credential_id).to_bytes(2, 'big') + self.credential_id + cose_key
        # flags: user present, user verified, attested credential data
        auth_data = self.auth_data(options['rp']['id'], 0x45, attested)
        return {
            'id': b64encode(self.credential_id), 'rawId': b64encode(self.credential_id), 'type': 'public-key',
            'authenticatorAttachment': 'platform',
            'response': {
                'clientDataJSON': b64encode(self.client_data('webauthn.create', options['challenge'])),
                'attestationObject': b64encode(cbor2.dumps({'fmt': 'none', 'attStmt': {}, 'authData': auth_data})),
                'transports': ['internal'],
            },
            'clientExtensionResults': {'credProps': {'rk': True}},
        }

    def get(self, options):
        self.sign_count += 1
        # flags: user present, user verified
        auth_data = self.auth_data(options['rpId'], 0x05)
        client_data = self.client_data('webauthn.get', options['challenge'])
        signature = self.key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        return {
            'id': b64encode(self.credential_id), 'rawId': b64encode(self.credential_id), 'type': 'public-key',
            'authenticatorAttachment': 'platform',
            'response': {
                'clientDataJSON': b64encode(client_data),
                'authenticatorData': b64encode(auth_data),
                'signature': b64encode(signature),
                'userHandle': self.user_handle,
            },
            'clientExtensionResults': {},
        }
