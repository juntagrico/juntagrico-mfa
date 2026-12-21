from django.contrib.auth.models import Group, Permission
from django.test import override_settings
from django.urls import reverse
from juntagrico.entity.depot import DepotCoordinator
from juntagrico.entity.jobs import ActivityArea, AreaCoordinator

from . import NOBODY, MfaTestCase, mfa_settings


def required(**required_for):
    return mfa_settings({'required_for': {**NOBODY, **required_for}})


class RequiredTests(MfaTestCase):
    def assertSetupRequired(self, member):
        response = self.assertGet(reverse('home'), member=member, code=302)
        self.assertRedirects(response, reverse('mfa') + '?next=%2F', fetch_redirect_response=False)

    def assertNotRequired(self, member):
        self.assertGet(reverse('home'), member=member)

    @override_settings(JUNTAGRICO_MFA={})
    def test_not_required_by_default(self):
        self.assertNotRequired(self.admin)

    @required(area_coordinators=True)
    def test_area_coordinators(self):
        area = ActivityArea.objects.create(name='Garten')
        AreaCoordinator.objects.create(area=area, member=self.member2, can_view_member=False)
        self.assertNotRequired(self.member2)
        AreaCoordinator.objects.filter(member=self.member2).update(can_view_member=True)
        self.assertSetupRequired(self.member2)

    @required(depot_coordinators=True)
    def test_depot_coordinators(self):
        DepotCoordinator.objects.create(depot=self.depot, member=self.member2, can_view_member=False)
        self.assertNotRequired(self.member2)
        DepotCoordinator.objects.filter(member=self.member2).update(can_view_member=True)
        self.assertSetupRequired(self.member2)

    @required(area_coordinators=True)
    def test_depot_coordinators_not_area_coordinators(self):
        DepotCoordinator.objects.create(depot=self.depot, member=self.member2, can_view_member=True)
        self.assertNotRequired(self.member2)

    @required(superusers=True)
    def test_superusers(self):
        self.assertSetupRequired(self.admin)
        self.assertNotRequired(self.member)

    @required(staff=True)
    def test_staff(self):
        self.member2.user.is_staff = True
        self.member2.user.save()
        self.member.user.is_staff = False
        self.member.user.save()
        self.assertSetupRequired(self.member2)
        self.assertNotRequired(self.member)

    @required(permissions=True)
    def test_permissions(self):
        self.member2.user.user_permissions.add(Permission.objects.get(codename='can_send_mails'))
        self.assertSetupRequired(self.member2)
        # also by a group
        group = Group.objects.create(name='Betriebsgruppe')
        group.permissions.add(Permission.objects.get(codename='view_member'))
        self.member.user.groups.add(group)
        self.assertSetupRequired(self.member)

    @required(groups=['Betriebsgruppe'])
    def test_groups(self):
        self.member2.user.groups.add(Group.objects.create(name='Betriebsgruppe'))
        self.member.user.groups.add(Group.objects.create(name='Andere'))
        self.assertSetupRequired(self.member2)
        self.assertNotRequired(self.member)

    @required(groups=True)
    def test_any_group(self):
        # also a group without permissions, e.g. the one that may impersonate
        self.member2.user.groups.add(Group.objects.create(name='impersonators'))
        self.assertSetupRequired(self.member2)
        self.assertNotRequired(self.member)

    @required(permissions=True)
    def test_group_without_permissions(self):
        self.member2.user.user_permissions.clear()
        self.member2.user.groups.add(Group.objects.create(name='impersonators'))
        self.assertNotRequired(self.member2)

    @required(superusers=True)
    def test_setup_pages_allowed(self):
        response = self.assertGet(reverse('mfa'), member=self.admin)
        self.assertContains(response, 'vorgeschrieben')
        self.assertGet(reverse('mfa-totp-setup'), member=self.admin)
        self.assertEqual(self.client.post(reverse('otp_webauthn:credential-registration-begin')).status_code, 200)

    @required(superusers=True)
    def test_redirect_explained_once(self):
        self.login(self.admin)
        response = self.client.get(reverse('home'), follow=True)
        self.assertContains(response, 'vorgeschrieben', count=1)

    @required(superusers=True)
    def test_fulfilled_with_method(self):
        self.create_passkey(self.admin)
        self.assertNotRequired(self.admin)

    @required(superusers=True)
    def test_backup_codes_alone_not_enough(self):
        self.create_backup_codes(self.admin)
        self.login(self.admin)
        response = self.client.get(reverse('home'))
        self.assertRedirects(response, reverse('mfa') + '?next=%2F', fetch_redirect_response=False)

    @required(superusers=True)
    def test_impersonating(self):
        # the impersonator decides; the impersonated member is not asked to set up a method
        self.member.user.is_superuser = True
        self.member.user.save()
        self.create_passkey(self.admin)
        self.login(self.admin)
        self.client.get(reverse('impersonate-start', args=[self.member.user.pk]))
        self.assertEqual(self.client.get(reverse('home')).status_code, 200)

    @mfa_settings({'totp': False, 'passkey': False, 'required_for': {'superusers': True}})
    def test_no_method_enabled(self):
        self.assertNotRequired(self.admin)


class VerifyPageTests(MfaTestCase):
    def test_without_methods(self):
        response = self.assertGet(reverse('mfa-verify'), code=302)
        self.assertRedirects(response, reverse('home'), fetch_redirect_response=False)

    def test_requires_login(self):
        self.assertEqual(self.client.get(reverse('mfa-verify')).status_code, 302)
        self.assertEqual(self.client.get(reverse('mfa')).status_code, 302)

    def test_verified_impersonator(self):
        self.create_totp(self.admin)
        self.create_totp(self.member)
        self.login(self.admin)
        self.client.get(reverse('impersonate-start', args=[self.member.user.pk]))
        self.assertEqual(self.client.get(reverse('home')).status_code, 200)


class InvitationTests(MfaTestCase):
    def test_invitation(self):
        response = self.assertGet(reverse('home'))
        self.assertContains(response, 'mfa-invitation')
        # later: hidden until the next login
        self.client.post(reverse('mfa-invitation-dismiss'), {'next': reverse('home')})
        self.assertNotContains(self.client.get(reverse('home')), 'mfa-invitation')
        self.login(self.member)
        self.assertNotContains(self.client.get(reverse('home')), 'mfa-invitation')

    def test_no_invitation_with_method(self):
        self.create_totp(self.member)
        self.assertNotContains(self.assertGet(reverse('home')), 'mfa-invitation')

    @mfa_settings({'invitation': False})
    def test_invitation_disabled(self):
        self.assertNotContains(self.assertGet(reverse('home')), 'mfa-invitation')

    def test_dismiss_redirect_stays_on_site(self):
        self.login(self.member)
        response = self.client.post(reverse('mfa-invitation-dismiss'), {'next': 'https://example.org/'})
        self.assertEqual(response.url, reverse('home'))


class MembershipPageTests(MfaTestCase):
    """The methods are managed from the membership page, not from an own menu entry"""

    def test_profile(self):
        response = self.assertGet(reverse('profile'))
        self.assertContains(response, f'href="{reverse("mfa")}"')
        self.assertContains(response, 'Noch nicht eingerichtet')
        self.create_passkey(self.member)
        self.assertContains(self.assertGet(reverse('profile')), 'mfa-set-up')

    def test_no_menu_entry(self):
        response = self.assertGet(reverse('home'))
        self.assertNotContains(response, 'Anmeldung &amp; Sicherheit')

    def test_membership_menu_active(self):
        response = self.assertGet(reverse('mfa'))
        self.assertEqual(response.wsgi_request.active_menu, 'membership')

    @mfa_settings({'totp': False, 'passkey': False})
    def test_no_link_without_methods(self):
        self.assertNotContains(self.assertGet(reverse('profile')), f'href="{reverse("mfa")}"')

    @override_settings(CONTACTS={'technical': 'it@example.org', 'for_members': 'members@example.org'})
    def test_contact(self):
        self.create_passkey(self.member)
        response = self.assertGet(reverse('mfa'))
        self.assertContains(response, 'it@example.org')
        self.assertNotContains(response, 'members@example.org')
