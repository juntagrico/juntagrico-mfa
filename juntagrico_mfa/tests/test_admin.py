from django.contrib.admin.helpers import ACTION_CHECKBOX_NAME
from django.contrib.auth.models import Permission
from django.core import mail
from django.urls import reverse
from django_otp.plugins.otp_totp.models import TOTPDevice
from django_otp_webauthn.models import WebAuthnCredential

from juntagrico_mfa import sessions
from juntagrico_mfa.models import BackupCodeDevice

from . import MfaTestCase

ACCOUNTS = 'admin:juntagrico_mfa_mfaaccount_changelist'


class RemovalByAdminTests(MfaTestCase):
    """Removing a method in the admin: as when the member removes it"""

    def test_passkey(self):
        passkey = self.create_passkey(self.member, name='Lost phone')
        self.create_totp(self.member)
        codes = self.create_backup_codes(self.member)
        generation = sessions.current(self.member.user)
        self.assertPost(reverse('admin:django_otp_webauthn_webauthncredential_delete', args=[passkey.pk]),
                        {'post': 'yes'}, code=302, member=self.admin)
        self.assertFalse(WebAuthnCredential.objects.filter(pk=passkey.pk).exists())
        # the other sessions end, the member is told
        self.assertGreater(sessions.current(self.member.user), generation)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn('Ein Passkey wurde von deinem Konto gelöscht', mail.outbox[0].body)
        self.assertIn('Lost phone', mail.outbox[0].body)
        # the authenticator app stays: the backup codes too
        self.assertEqual(BackupCodeDevice.objects.get(user=self.member.user).remaining, len(codes))

    def test_last_method(self):
        device = self.create_totp(self.member)
        self.create_backup_codes(self.member)
        # bulk delete in the list
        self.assertPost(reverse('admin:otp_totp_totpdevice_changelist'), {
            'action': 'delete_selected', ACTION_CHECKBOX_NAME: [device.pk], 'post': 'yes',
        }, code=302, member=self.admin)
        self.assertFalse(TOTPDevice.objects.filter(user=self.member.user).exists())
        # backup codes are removed with the last method
        self.assertFalse(BackupCodeDevice.objects.filter(user=self.member.user).exists())
        self.assertIn('zurückgesetzt', mail.outbox[0].body)

    def test_search(self):
        self.create_passkey(self.member, name='Laptop')
        response = self.assertGet(reverse('admin:django_otp_webauthn_webauthncredential_changelist'),
                                  member=self.admin, data={'q': self.member.email})
        self.assertContains(response, 'Laptop')


class MfaAccountAdminTests(MfaTestCase):
    def test_overview(self):
        self.create_passkey(self.member)
        self.create_passkey(self.member, name='Phone')
        self.create_backup_codes(self.member, count=4)
        self.create_totp(self.member2)
        response = self.assertGet(reverse(ACCOUNTS), member=self.admin, data={'method': 'passkey'})
        self.assertContains(response, self.member.email)
        self.assertNotContains(response, self.member2.email)
        account = response.context['cl'].result_list.get(pk=self.member.user.pk)
        self.assertEqual((account.passkey_count, account.totp_count, account.backup_code_count), (2, 0, 4))
        response = self.assertGet(reverse(ACCOUNTS), member=self.admin, data={'method': 'none'})
        self.assertNotContains(response, self.member.email)
        self.assertNotContains(response, self.member2.email)
        # details
        response = self.assertGet(reverse('admin:juntagrico_mfa_mfaaccount_change', args=[self.member.user.pk]),
                                  member=self.admin)
        self.assertContains(response, 'Phone')

    def test_no_delete(self):
        # it would delete the user
        self.assertGet(reverse('admin:juntagrico_mfa_mfaaccount_delete', args=[self.member.user.pk]),
                       member=self.admin, code=403)

    def reset(self, data=None, member=None):
        return self.assertPost(reverse(ACCOUNTS), {
            'action': 'reset', ACTION_CHECKBOX_NAME: [self.member.user.pk], **(data or {}),
        }, code=302 if data else 200, member=member or self.admin)

    def test_reset(self):
        self.create_passkey(self.member)
        self.create_totp(self.member)
        self.create_backup_codes(self.member)
        self.create_passkey(self.member2)
        generation = sessions.current(self.member.user)
        # confirmation first
        self.assertContains(self.reset(), self.member.email)
        self.assertTrue(WebAuthnCredential.objects.filter(user=self.member.user).exists())
        self.reset({'post': 'yes'})
        user = self.member.user
        self.assertFalse(WebAuthnCredential.objects.filter(user=user).exists())
        self.assertFalse(TOTPDevice.objects.filter(user=user).exists())
        self.assertFalse(BackupCodeDevice.objects.filter(user=user).exists())
        self.assertGreater(sessions.current(user), generation)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, [self.member.email])
        self.assertIn('Die Administration hat die Zwei-Faktor-Anmeldung', mail.outbox[0].body)
        # only the selected accounts
        self.assertTrue(WebAuthnCredential.objects.filter(user=self.member2.user).exists())

    def test_reset_needs_permission(self):
        # staff that may see the overview, but not reset
        staff = self.member3
        staff.user.is_staff = True
        staff.user.save()
        staff.user.user_permissions.add(Permission.objects.get(codename='view_mfaaccount'))
        self.create_passkey(self.member)
        response = self.assertGet(reverse(ACCOUNTS), member=staff)
        self.assertNotContains(response, 'value="reset"')
        self.assertPost(reverse(ACCOUNTS), {'action': 'reset', ACTION_CHECKBOX_NAME: [self.member.user.pk],
                                            'post': 'yes'}, member=staff)
        self.assertTrue(WebAuthnCredential.objects.filter(user=self.member.user).exists())
        staff.user.user_permissions.add(Permission.objects.get(codename='reset_mfaaccount'))
        self.assertContains(self.assertGet(reverse(ACCOUNTS), member=staff), 'value="reset"')
