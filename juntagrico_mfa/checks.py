"""
Checks of the configuration (manage.py check, also at the start): a wrong one would let the password through.
"""
from django.conf import settings
from django.contrib.auth.backends import ModelBackend
from django.core.checks import Error, Warning, register
from django.utils.module_loading import import_string

from juntagrico_mfa import backends, conf


@register('security')
def check_backends(app_configs, **kwargs):
    configured = list(settings.AUTHENTICATION_BACKENDS)
    password_backends = conf.get('auth_backends')
    errors = []
    if backends.PATH not in configured:
        errors.append(Error(
            f'{backends.PATH} is missing in AUTHENTICATION_BACKENDS.',
            hint='It replaces the password backends, put them into JUNTAGRICO_MFA["auth_backends"].',
            id='juntagrico_mfa.E001',
        ))
    if backends.PATH in password_backends:
        errors.append(Error(
            f'{backends.PATH} must not be in JUNTAGRICO_MFA["auth_backends"].',
            id='juntagrico_mfa.E002',
        ))
    for path in configured:
        if path == backends.PATH:
            continue
        if path in password_backends:
            errors.append(Error(
                f'{path} is in AUTHENTICATION_BACKENDS and in JUNTAGRICO_MFA["auth_backends"].',
                hint='Remove it from AUTHENTICATION_BACKENDS: there, it would accept the password of accounts '
                     'with a passkey.',
                id='juntagrico_mfa.E003',
            ))
            continue
        # AxesBackend of django-axes is a ModelBackend, but only checks the lockout
        if path.startswith('axes.'):
            continue
        try:
            backend = import_string(path)
        except ImportError:
            continue
        if isinstance(backend, type) and issubclass(backend, ModelBackend):
            errors.append(Warning(
                f'{path} in AUTHENTICATION_BACKENDS checks passwords, but not with juntagrico-mfa.',
                hint='Move it to JUNTAGRICO_MFA["auth_backends"]: a passkey replaces the password only there.',
                id='juntagrico_mfa.W001',
            ))
    return errors
