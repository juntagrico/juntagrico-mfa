"""
Settings of juntagrico-mfa, in the setting JUNTAGRICO_MFA (a dict). See the README.
"""
from django.conf import settings

DEFAULTS = {
    # methods the members can use
    'totp': True,  # authenticator app (time based one time passwords)
    'passkey': True,
    'backup_codes': True,
    # the password backends, used by juntagrico_mfa.backends.MfaBackend instead of AUTHENTICATION_BACKENDS:
    # a passkey replaces them
    'auth_backends': ['juntagrico.util.auth.AuthenticateWithEmail'],
    # a passkey replaces the password: accounts with a passkey can not log in with their password.
    # Set to False e.g. on staging, to test with passwords
    'passkey_replaces_password': True,
    # invite members without a method on the start page
    'invitation': True,
    # members that must set up a method. Any of these conditions, nobody by default:
    'required_for': {
        'superusers': False,
        'staff': False,
        'permissions': False,  # members with any permission, directly or by a group
        'groups': [],  # names of groups
        'area_coordinators': False,  # coordinators of activity areas that can see the members
        'depot_coordinators': False,  # coordinators of depots that can see the members
    },
    'backup_code_count': 10,
    # seconds a confirmation with a method (or the password, without methods) is valid for changes of the login
    'confirmation_timeout': 300,
    # days the link "Das war ich nicht" in the security emails is valid
    'not_me_days': 7,
    # email the member when a method is added or removed, backup codes are created or used, or the email address changes
    'security_emails': True,
    # name of the account in authenticator apps, default: the organisation name of juntagrico
    'totp_issuer': None,
}


def get(key):
    value = getattr(settings, 'JUNTAGRICO_MFA', {}).get(key, DEFAULTS[key])
    if key == 'required_for':
        return {**DEFAULTS['required_for'], **value}
    return value
