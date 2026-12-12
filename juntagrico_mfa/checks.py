"""
Checks of the configuration (manage.py check, also at the start): a wrong one would let the password through.
"""
import inspect

from django.conf import settings
from django.core.checks import Error, register
from django.utils.module_loading import import_string

from juntagrico_mfa import backends, conf, methods

# the backends of juntagrico and Django, and their replacement
REPLACEMENTS = {
    'juntagrico.util.auth.AuthenticateWithEmail': 'juntagrico_mfa.backends.AuthenticateWithEmail',
    'django.contrib.auth.backends.ModelBackend': 'juntagrico_mfa.backends.ModelBackend',
}


def checks_password(backend_class):
    """Its authenticate takes a password, e.g. ModelBackend or LDAP. Not e.g. RemoteUserBackend or with tokens."""
    try:
        return 'password' in inspect.signature(backend_class.authenticate).parameters
    except (AttributeError, TypeError, ValueError):
        return False


@register('security')
def check_backends(app_configs, **kwargs):
    if not methods.enabled(methods.PASSKEY):
        return []
    configured = []
    for path in settings.AUTHENTICATION_BACKENDS:
        # django-axes only checks the lockout. Not imported: its models need the app
        if path.startswith('axes.'):
            continue
        try:
            configured.append((path, import_string(path)))
        except ImportError:
            # Django reports it at the login
            continue
    errors = []
    if not any(issubclass(backend, backends.PasskeyBackend) for _, backend in configured if isinstance(backend, type)):
        errors.append(Error(
            f'{backends.PASSKEY_BACKEND} is missing in AUTHENTICATION_BACKENDS.',
            hint='Without it, members can not log in with their passkey.',
            id='juntagrico_mfa.E001',
        ))
    if not conf.get('passkey_replaces_password'):
        return errors
    for path, backend in configured:
        if isinstance(backend, type) and checks_password(backend) and not backends.replaces_password(backend):
            replacement = REPLACEMENTS.get(path)
            errors.append(Error(
                f'{path} in AUTHENTICATION_BACKENDS accepts the password of accounts with a passkey.',
                hint=f'Use {replacement} instead.' if replacement else
                'Use a subclass decorated with juntagrico_mfa.backends.passkey_replaces_password.',
                id='juntagrico_mfa.E002',
            ))
    return errors
