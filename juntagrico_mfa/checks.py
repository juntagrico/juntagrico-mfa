"""
Checks of the configuration (manage.py check, also at the start).
MfaMiddleware asks for the second factor after the password: without it, or in the wrong place, the password is enough.
"""
from django.conf import settings
from django.core.checks import Error, register
from django.utils.module_loading import import_string

from juntagrico_mfa import backends, methods

MIDDLEWARE = 'juntagrico_mfa.middleware.MfaMiddleware'
# MfaMiddleware must come after these (if installed), and before those
AFTER = ('django_otp.middleware.OTPMiddleware', 'impersonate.middleware.ImpersonateMiddleware')
BEFORE = ('juntagrico.middleware.RequirePasswordChangeMiddleware',)
REQUIRED = ('django_otp.middleware.OTPMiddleware',)


@register('security')
def check_middleware(app_configs, **kwargs):
    if not methods.any_enabled():
        return []
    middleware = list(settings.MIDDLEWARE)
    if MIDDLEWARE not in middleware:
        return [Error(
            f'{MIDDLEWARE} is missing in MIDDLEWARE.',
            hint='Without it, the password is enough to log in to accounts with a second factor.',
            id='juntagrico_mfa.E002',
        )]
    errors = [Error(
        f'{path} is missing in MIDDLEWARE.',
        hint=f'{MIDDLEWARE} needs it to know if the second factor is verified.',
        id='juntagrico_mfa.E003',
    ) for path in REQUIRED if path not in middleware]
    position = middleware.index(MIDDLEWARE)
    for path in AFTER:
        if path in middleware and middleware.index(path) > position:
            errors.append(Error(
                f'{MIDDLEWARE} must come after {path} in MIDDLEWARE.',
                id='juntagrico_mfa.E004',
            ))
    for path in BEFORE:
        if path in middleware and middleware.index(path) < position:
            errors.append(Error(
                f'{MIDDLEWARE} must come before {path} in MIDDLEWARE.',
                id='juntagrico_mfa.E004',
            ))
    return errors


@register('security')
def check_backends(app_configs, **kwargs):
    if not methods.enabled(methods.PASSKEY):
        return []
    for path in settings.AUTHENTICATION_BACKENDS:
        # django-axes only checks the lockout. Not imported: its models need the app
        if path.startswith('axes.'):
            continue
        try:
            backend = import_string(path)
        except ImportError:
            # Django reports it at the login
            continue
        if isinstance(backend, type) and issubclass(backend, backends.PasskeyBackend):
            return []
    return [Error(
        f'{backends.PASSKEY_BACKEND} is missing in AUTHENTICATION_BACKENDS.',
        hint='Without it, members can not log in with their passkey.',
        id='juntagrico_mfa.E001',
    )]
