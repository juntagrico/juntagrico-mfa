"""
Settings for the tests and local development of juntagrico-mfa.
They also serve as example: see the README for the settings a juntagrico project needs.
"""
import os
from pathlib import Path

from juntagrico.defaults import richtextfield_config

BASE_DIR = Path(__file__).resolve().parent

DEBUG = True

ALLOWED_HOSTS = ['.localhost', '127.0.0.1', '[::1]']

SECRET_KEY = 'fake-key'

INSTALLED_APPS = [
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.sites',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'juntagrico.apps.JuntagricoAdminConfig',
    'impersonate',
    # before juntagrico, to extend its templates
    'juntagrico_mfa',
    'juntagrico',
    'django_otp',
    'django_otp.plugins.otp_totp',
    'django_otp_webauthn',
    'crispy_forms',
    'crispy_bootstrap4',
    'adminsortable2',
    'django_select2',
    'polymorphic',
    'import_export',
    'djrichtextfield',
]

# django-axes is optional: used if the project has it. JUNTAGRICO_MFA_AXES=0 tests without it
AXES = os.environ.get('JUNTAGRICO_MFA_AXES', '1') != '0'
if AXES:
    INSTALLED_APPS.append('axes')

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': os.environ.get('JUNTAGRICO_MFA_DATABASE', 'dev.db'),
    }
}

ROOT_URLCONF = 'testurls'

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django_otp.middleware.OTPMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'impersonate.middleware.ImpersonateMiddleware',
    # after OTPMiddleware and ImpersonateMiddleware, before RequirePasswordChangeMiddleware
    'juntagrico_mfa.middleware.MfaMiddleware',
    'juntagrico.middleware.RequirePasswordChangeMiddleware',
    'django.contrib.sites.middleware.CurrentSiteMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]
if AXES:
    MIDDLEWARE.append('axes.middleware.AxesMiddleware')

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.contrib.auth.context_processors.auth',
                'django.template.context_processors.debug',
                'django.template.context_processors.i18n',
                'django.template.context_processors.media',
                'django.template.context_processors.request',
                'django.template.context_processors.static',
                'django.template.context_processors.tz',
                'django.contrib.messages.context_processors.messages',
                'juntagrico.context_processors.vocabulary',
            ],
        },
    },
]

EMAIL_BACKEND = 'django.core.mail.backends.console.EmailBackend'

AUTHENTICATION_BACKENDS = (
    *(['axes.backends.AxesStandaloneBackend'] if AXES else []),
    # login with passkeys. Before AuthenticateWithEmail: refuses the password of accounts with a passkey
    'juntagrico_mfa.backends.PasskeyBackend',
    'juntagrico.util.auth.AuthenticateWithEmail',
)

LOGIN_REDIRECT_URL = '/'

SITE_ID = 1

STATIC_ROOT = BASE_DIR / 'static'
STATIC_URL = '/static/'

LANGUAGE_CODE = 'de'
USE_TZ = True

CRISPY_TEMPLATE_PACK = 'bootstrap4'

DJRICHTEXTFIELD_CONFIG = richtextfield_config('de')

IMPERSONATE = {
    'REDIRECT_URL': '/my/profile',
}

# django-otp-webauthn
OTP_WEBAUTHN_RP_ID = 'localhost'
OTP_WEBAUTHN_RP_NAME = 'juntagrico-mfa'
OTP_WEBAUTHN_ALLOWED_ORIGINS = ['http://localhost:8000']

# django-axes
AXES_FAILURE_LIMIT = 5

# juntagrico-mfa: all settings, see README
# the tests set who must use a method (the defaults: admins and coordinators)
JUNTAGRICO_MFA = {
    'required_for': {'superusers': False, 'staff': False, 'permissions': False, 'area_coordinators': False},
}
