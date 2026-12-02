# juntagrico-mfa

[![juntagrico-ci](https://github.com/juntagrico/juntagrico-mfa/actions/workflows/juntagrico-ci.yml/badge.svg?branch=main&event=push)](https://github.com/juntagrico/juntagrico-mfa/actions/workflows/juntagrico-ci.yml)
[![image](https://img.shields.io/pypi/v/juntagrico-mfa.svg)](https://pypi.python.org/pypi/juntagrico-mfa)
[![image](https://img.shields.io/pypi/l/juntagrico-mfa.svg)](https://pypi.python.org/pypi/juntagrico-mfa)

Two-factor authentication for [juntagrico](https://github.com/juntagrico/juntagrico):

- **Passkeys**: login without password, with fingerprint, face recognition or the PIN of the device.
  A passkey counts as two factors and replaces the password.
- **Authenticator app** (TOTP): a code from an app like Google Authenticator after the password.
- **Backup codes**: single use codes, if the other methods are not available. Shown once and stored as hashes only.

Each method can be enabled separately. Members manage their methods from their membership page ("Mitgliedschaft"),
on the page "Anmeldung & Sicherheit" (`/my/mfa/`). The start page invites them. A setting makes two-factor authentication mandatory for members with
certain privileges or groups.

Based on [django-otp](https://github.com/django-otp/django-otp) and
[django-otp-webauthn](https://github.com/Stormbase/django-otp-webauthn).

## Installation

Requires the login hooks of juntagrico 2.2. Until its release: juntagrico from the branch `feature/mfa-hooks`.

    pip install juntagrico-mfa

### settings.py

```python
INSTALLED_APPS = [
    # ...
    'juntagrico_mfa',  # before juntagrico, to extend its templates
    'juntagrico',
    'django_otp',
    'django_otp.plugins.otp_totp',
    'django_otp_webauthn',
    # ...
]

MIDDLEWARE = [
    # ...
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django_otp.middleware.OTPMiddleware',
    # ...
    'impersonate.middleware.ImpersonateMiddleware',
    # after OTPMiddleware and ImpersonateMiddleware, before RequirePasswordChangeMiddleware
    'juntagrico_mfa.middleware.MfaMiddleware',
    'juntagrico.middleware.RequirePasswordChangeMiddleware',
    # ...
]

AUTHENTICATION_BACKENDS = (
    # 'axes.backends.AxesStandaloneBackend',  # if you use django-axes, first
    # login with passkeys. Before AuthenticateWithEmail: refuses the password of accounts with a passkey
    'juntagrico_mfa.backends.PasskeyBackend',
    'juntagrico.util.auth.AuthenticateWithEmail',
)

# Passkeys (django-otp-webauthn): the domain of your juntagrico, without protocol and port
OTP_WEBAUTHN_RP_ID = 'my.example.org'
OTP_WEBAUTHN_RP_NAME = 'My cooperative'
OTP_WEBAUTHN_ALLOWED_ORIGINS = ['https://my.example.org']
```

Passkeys only work on HTTPS and on `localhost`, not on IP addresses like `127.0.0.1`.
Changing `OTP_WEBAUTHN_RP_ID` later makes all passkeys invalid.

### urls.py

Before `juntagrico.urls`: juntagrico-mfa replaces the password reset of juntagrico (same URLs).

```python
urlpatterns = [
    # ...
    path('', include('juntagrico_mfa.urls')),
    path('', include('juntagrico.urls')),
]
```

Then run `python manage.py migrate`.

## Settings

All settings are optional, in one dict:

```python
JUNTAGRICO_MFA = {
    # methods the members can use
    'totp': True,  # authenticator app
    'passkey': True,
    'backup_codes': True,
    # accounts with a passkey can't log in with only their password. False e.g. on staging, to test with passwords
    'passkey_replaces_password': True,
    # invite members without a method on the start page
    'invitation': True,
    # members that must set up a method (any of these conditions)
    'required_for': {
        'superusers': False,
        'staff': False,
        'permissions': False,  # members with any permission, directly or by a group
        'groups': [],  # names of groups, e.g. ['Betriebsgruppe']
    },
    'backup_code_count': 10,
    # email the member when a method is added or removed, backup codes are created or a backup code is used
    'security_emails': True,
    # name in the authenticator apps, default: ORGANISATION_NAME of juntagrico
    'totp_issuer': None,
}
```

## How the login works

| The account has | Login |
|---|---|
| no method | password |
| passkey | passkey only. The password is refused with a message naming the IT contact (`CONTACTS['technical']`), unless the account has backup codes |
| passkey and backup codes | passkey, or password and a backup code (if the passkeys are lost) |
| authenticator app | password and a code from the app or a backup code |

- After the password, every page asks for the second factor first (`/mfa/verify/`), also the django admin.
  An account with a passkey can also confirm with the passkey there.
- Members that must use two-factor authentication (`required_for`) are sent to the page to set up a method.
- Backup codes alone don't count as method: they are removed with the last method.
- While impersonating, the methods of the impersonated member can't be changed and are not asked for.

### Password reset

- Accounts with a passkey and without backup codes get an email to contact the IT contact of juntagrico
  (`CONTACTS['technical']`) instead of the reset link.
  The page after the request looks the same for all addresses.
- Accounts with a passkey and backup codes need a backup code to set the new password. They are then logged in and
  can add a new passkey.
- Accounts with an authenticator app reset their password as usual, the app is still needed to log in.

### Lost access

Administrators delete the methods of a member in the django admin: "WebAuthn credentials", "TOTP devices" and
"Backup-Codes" (only the number of remaining codes is shown).

### Brute force protection

django-otp makes every wrong code wait longer before the next try.

[django-axes](https://github.com/jazzband/django-axes) is no dependency of juntagrico-mfa, but it is used if the
project has it (in `INSTALLED_APPS`): wrong codes count as failed logins (signal `user_login_failed`), so django-axes
locks the account like after wrong passwords, and the code page logs it out. The password of an account with a passkey
(without backup codes) is refused with `PermissionDenied`, which django-axes also counts as failed login.

## Security notes

- **Backup codes** are stored as HMAC with `SECRET_KEY`: the database alone is not enough to find them.
  Changing `SECRET_KEY` makes them invalid, unless the old key stays in `SECRET_KEY_FALLBACKS`.
- New backup codes are kept in the session until the member confirms that they saved them (or logs out).
- **Security emails** tell the member about every added or removed method, new backup codes and a used backup code,
  with the IT contact, in case somebody else did it.
- **Admins** with the permissions on "TOTP devices" can see the QR code of a member's authenticator app in the django
  admin, and could copy it. Only give these permissions to people who manage the logins.
- URLs in juntagrico's `ALWAYS_ALLOWED_URLNAMES` are reachable before the second factor too: don't add pages
  with personal data there.
- **Disabling a method** in `JUNTAGRICO_MFA` removes the protection of the accounts that use it, without notice.
- Removing a method or creating new backup codes does not ask for a second factor again: the session is verified
  already. The security emails make such changes visible.

## Development

Needs a checkout of juntagrico next to this repository (`../juntagrico`), on the branch `feature/mfa-hooks`
until juntagrico 2.2 is released.

    python -m venv .venv
    .venv/bin/pip install -r requirements.txt
    .venv/bin/python manage.py migrate
    .venv/bin/python manage.py runserver localhost:8000

Open http://localhost:8000 (not 127.0.0.1, see passkeys above).

Tests, lint and dependency check:

    .venv/bin/python manage.py test juntagrico_mfa
    .venv/bin/ruff check --preview .
    .venv/bin/deptry .

## Release

1. Set `__version__` in `juntagrico_mfa/__init__.py`.
2. Publish a GitHub release with the version as tag. Pre-releases (e.g. `0.1.0rc1`) go to TestPyPI, releases to PyPI
   (trusted publishing, see `.github/workflows/python-publish.yml`).

## License

LGPL-3.0, see `LICENSE`.
