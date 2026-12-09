from django_otp_webauthn.helpers import WebAuthnHelper

from juntagrico_mfa import methods, passkey_names


class PasskeyHelper(WebAuthnHelper):
    """
    Shows the email and the name of the member in the passkey managers of the browsers and devices.
    Names the new passkeys after the passkey manager and the device (juntagrico_mfa.passkey_names).
    """

    def get_credential_name(self, user):
        return user.member.email

    def get_credential_display_name(self, user):
        return f'{user.member.first_name} {user.member.last_name}'

    def create_credential(self, user, response, *args, **kwargs):
        device = super().create_credential(user, response, *args, **kwargs)
        existing = set(methods.passkeys(user).values_list('name', flat=True))
        device.name = passkey_names.default_name(device.aaguid, self.request.META.get('HTTP_USER_AGENT'), existing)
        return device
