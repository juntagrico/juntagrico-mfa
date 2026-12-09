from django.contrib import admin, messages
from django.contrib.admin import helpers
from django.db.models import Count, Q
from django.template.response import TemplateResponse
from django.utils.translation import gettext_lazy as _, ngettext
from django_otp.plugins.otp_totp.admin import TOTPDeviceAdmin
from django_otp.plugins.otp_totp.models import TOTPDevice
from django_otp_webauthn.admin import WebAuthnCredentialAdmin
from django_otp_webauthn.models import WebAuthnCredential

from juntagrico_mfa import administration, methods, passkey_names
from juntagrico_mfa.models import BackupCodeDevice, MfaAccount

USER_SEARCH_FIELDS = ['user__username', 'user__member__email', 'user__member__first_name', 'user__member__last_name']


class RemovalByAdminMixin:
    """
    Removing a method in the admin has the same consequences as when the member removes it:
    the other sessions end, backup codes without method are removed, the member gets a security email.
    """
    removal_event = None

    def removed_name(self, obj):
        return ''

    def delete_model(self, request, obj):
        user, name = obj.user, self.removed_name(obj)
        super().delete_model(request, obj)
        administration.removed(user, self.removal_event, name)

    def delete_queryset(self, request, queryset):
        removed = [(obj.user, self.removed_name(obj)) for obj in queryset.select_related('user')]
        super().delete_queryset(request, queryset)
        for user, name in removed:
            administration.removed(user, self.removal_event, name)


class MfaWebAuthnCredentialAdmin(RemovalByAdminMixin, WebAuthnCredentialAdmin):
    removal_event = 'passkey_removed'
    search_fields = ['name', *USER_SEARCH_FIELDS]

    def removed_name(self, obj):
        return passkey_names.display_name(obj)


class MfaTOTPDeviceAdmin(RemovalByAdminMixin, TOTPDeviceAdmin):
    removal_event = 'totp_removed'
    search_fields = USER_SEARCH_FIELDS


# replace the admins of django-otp-webauthn and django-otp, whichever app is loaded first
for model, model_admin in [(WebAuthnCredential, MfaWebAuthnCredentialAdmin), (TOTPDevice, MfaTOTPDeviceAdmin)]:
    if admin.site.is_registered(model):
        admin.site.unregister(model)
    admin.site.register(model, model_admin)


@admin.register(BackupCodeDevice)
class BackupCodeDeviceAdmin(admin.ModelAdmin):
    """Only the number of remaining codes: the codes are stored as hashes"""
    list_display = ['user', 'remaining', 'created_at', 'last_used_at']
    search_fields = USER_SEARCH_FIELDS
    fields = ['user', 'name', 'remaining', 'created_at', 'last_used_at']
    readonly_fields = fields

    def has_add_permission(self, request):
        return False

    def delete_queryset(self, request, queryset):
        users = [device.user for device in queryset.select_related('user')]
        super().delete_queryset(request, queryset)
        for user in users:
            administration.notify(user, 'backup_codes_removed')

    def delete_model(self, request, obj):
        user = obj.user
        super().delete_model(request, obj)
        administration.notify(user, 'backup_codes_removed')


class MethodFilter(admin.SimpleListFilter):
    title = _('Methode')
    parameter_name = 'method'

    def lookups(self, request, model_admin):
        return [
            ('any', _('Eingerichtet')),
            ('none', _('Keine')),
            ('passkey', _('Passkey')),
            ('totp', _('Authenticator-App')),
            ('backup_codes', _('Backup-Codes')),
        ]

    def queryset(self, request, queryset):
        has_method = Q(passkey_count__gt=0) | Q(totp_count__gt=0)
        return {
            'any': queryset.filter(has_method),
            'none': queryset.exclude(has_method),
            'passkey': queryset.filter(passkey_count__gt=0),
            'totp': queryset.filter(totp_count__gt=0),
            'backup_codes': queryset.filter(backup_code_count__gt=0),
        }.get(self.value(), queryset)


@admin.register(MfaAccount)
class MfaAccountAdmin(admin.ModelAdmin):
    """
    Overview of the methods per member, and the way back if a member lost them: "Zurücksetzen".
    Only to look at: the methods are changed by the members, or removed here or in their own admins.
    """
    list_display = ['username', 'member_name', 'member_email', 'passkey_count', 'totp', 'backup_code_count',
                    'required']
    list_filter = [MethodFilter]
    search_fields = ['username', 'member__email', 'member__first_name', 'member__last_name']
    fields = ['username', 'member_name', 'member_email', 'passkey_list', 'totp', 'backup_code_count', 'required']
    readonly_fields = fields
    actions = ['reset']

    def get_queryset(self, request):
        return super().get_queryset(request).select_related('member').annotate(
            passkey_count=Count('webauthncredential', distinct=True),
            totp_count=Count('totpdevice', filter=Q(totpdevice__confirmed=True), distinct=True),
            backup_code_count=Count('backupcodedevice__codes', distinct=True),
        )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        # it would delete the user
        return False

    def has_reset_permission(self, request):
        return request.user.has_perm('juntagrico_mfa.reset_mfaaccount')

    @admin.display(description=_('Name'))
    def member_name(self, user):
        member = getattr(user, 'member', None)
        return f'{member.first_name} {member.last_name}' if member else '-'

    @admin.display(description=_('E-Mail'))
    def member_email(self, user):
        member = getattr(user, 'member', None)
        return member.email if member else '-'

    @admin.display(description=_('Passkeys'), ordering='passkey_count')
    def passkey_count(self, user):
        return user.passkey_count

    @admin.display(description=_('Passkeys'))
    def passkey_list(self, user):
        passkeys = methods.passkeys(user).order_by('created_at')
        return ', '.join(passkey_names.display_name(passkey) for passkey in passkeys) or '-'

    @admin.display(description=_('Authenticator-App'), boolean=True, ordering='totp_count')
    def totp(self, user):
        return user.totp_count > 0

    @admin.display(description=_('Backup-Codes'), ordering='backup_code_count')
    def backup_code_count(self, user):
        return user.backup_code_count

    @admin.display(description=_('Vorgeschrieben'), boolean=True)
    def required(self, user):
        return methods.is_required(user)

    @admin.action(description=_('Zwei-Faktor-Anmeldung zurücksetzen'), permissions=['reset'])
    def reset(self, request, queryset):
        """After a confirmation: removes all methods, ends the sessions and tells the members"""
        if request.POST.get('post'):
            users = list(queryset)
            for user in users:
                administration.reset(user)
            self.message_user(request, ngettext(
                'Die Zwei-Faktor-Anmeldung von {count} Konto ist zurückgesetzt.',
                'Die Zwei-Faktor-Anmeldung von {count} Konten ist zurückgesetzt.',
                len(users),
            ).format(count=len(users)), messages.SUCCESS)
            return None
        return TemplateResponse(request, 'admin/juntagrico_mfa/mfaaccount/reset_confirmation.html', {
            **self.admin_site.each_context(request),
            'title': _('Zwei-Faktor-Anmeldung zurücksetzen'),
            'opts': self.model._meta,
            'accounts': queryset,
            'action_checkbox_name': helpers.ACTION_CHECKBOX_NAME,
        })
