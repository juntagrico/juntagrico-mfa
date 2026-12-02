from django.contrib import admin
from django_otp_webauthn.admin import WebAuthnCredentialAdmin
from django_otp_webauthn.models import WebAuthnCredential

from juntagrico_mfa.models import BackupCodeDevice


@admin.register(BackupCodeDevice)
class BackupCodeDeviceAdmin(admin.ModelAdmin):
    """Only the number of remaining codes: the codes are stored as hashes"""
    list_display = ['user', 'remaining', 'created_at', 'last_used_at']
    search_fields = ['user__username', 'user__member__email', 'user__member__first_name', 'user__member__last_name']
    fields = ['user', 'name', 'remaining', 'created_at', 'last_used_at']
    readonly_fields = fields

    def has_add_permission(self, request):
        return False


if not admin.site.is_registered(WebAuthnCredential):
    admin.site.register(WebAuthnCredential, WebAuthnCredentialAdmin)
