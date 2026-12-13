# juntagrico-mfa

[![juntagrico-ci](https://github.com/juntagrico/juntagrico-mfa/actions/workflows/juntagrico-ci.yml/badge.svg?branch=main&event=push)](https://github.com/juntagrico/juntagrico-mfa/actions/workflows/juntagrico-ci.yml)
[![PyPI](https://img.shields.io/pypi/v/juntagrico-mfa.svg)](https://pypi.org/project/juntagrico-mfa/)
[![License](https://img.shields.io/pypi/l/juntagrico-mfa.svg)](https://pypi.org/project/juntagrico-mfa/)

Two-factor authentication for [juntagrico](https://github.com/juntagrico/juntagrico):

- **Passkeys**: login without password, with fingerprint, face recognition or the PIN of the device.
  A passkey counts as two factors and replaces the password.
- **Authenticator app** (TOTP): a code from an app like Google Authenticator after the password.
- **Backup codes**: single use codes, if the other methods are not available. Shown once and stored as hashes only.

Each method can be enabled separately. Members manage their methods from their membership page ("Mitgliedschaft"),
on the page "Anmeldung & Sicherheit" (`/my/mfa/`): add, rename and remove passkeys (with name, date added and last
use), the authenticator app and backup codes. Every change of the login needs a fresh confirmation. The start page
invites members without a method. Nobody must use two-factor authentication by default: `required_for` makes it
mandatory, e.g. for admins.

If a member lost their methods, administrators reset them in the django admin ("Zwei-Faktor-Anmeldungen"), where they
also see the methods of all accounts.

The texts are German, like in juntagrico, with translations to the other languages of juntagrico: English, Spanish,
French, Italian, Dutch and Portuguese.

![The page "Anmeldung & Sicherheit" with a passkey, the authenticator app and backup codes](https://raw.githubusercontent.com/juntagrico/juntagrico-mfa/main/docs/anmeldung-und-sicherheit.png)

Based on [django-otp](https://github.com/django-otp/django-otp) and
[django-otp-webauthn](https://github.com/Stormbase/django-otp-webauthn).

## Installation

Requires the login hooks of juntagrico 2.1.3. Until its release: juntagrico from the branch `feature/mfa-hooks`.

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
    'juntagrico_mfa.backends.PasskeyBackend',
    # instead of juntagrico.util.auth.AuthenticateWithEmail: refuses the password of accounts with a passkey
    'juntagrico_mfa.backends.AuthenticateWithEmail',
    # backends that a passkey does not replace, e.g. with tokens
)

# Passkeys (django-otp-webauthn): the domain of your juntagrico, without protocol and port
OTP_WEBAUTHN_RP_ID = 'my.example.org'
OTP_WEBAUTHN_RP_NAME = 'My cooperative'
OTP_WEBAUTHN_ALLOWED_ORIGINS = ['https://my.example.org']
```

A passkey replaces the password: if a backend accepts the password of an account with a passkey, the login is refused.
`juntagrico_mfa.backends` has the backends of juntagrico (`AuthenticateWithEmail`) and Django (`ModelBackend`) with
this rule. For other password backends, e.g. your own, use the decorator `passkey_replaces_password`:

```python
from juntagrico.util.auth import AuthenticateWithEmail
from juntagrico_mfa.backends import passkey_replaces_password


@passkey_replaces_password
class MyAuthenticateWithEmail(AuthenticateWithEmail):  # in AUTHENTICATION_BACKENDS
    ...  # your changes
```

`manage.py check` reports password backends without the rule, and a missing `PasskeyBackend`.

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
    # members that must set up a method (any of these conditions), nobody by default.
    # Admins and coordinators see the addresses of the members: consider making it mandatory for them
    'required_for': {
        'superusers': False,
        'staff': False,
        'permissions': False,  # members with any permission, directly or by a group
        'groups': [],  # names of groups, e.g. ['Betriebsgruppe']
        'area_coordinators': False,  # coordinators of activity areas that can see the members
        'depot_coordinators': False,  # coordinators of depots that can see the members
    },
    'backup_code_count': 10,
    # seconds a confirmation is valid for changes of the login
    'confirmation_timeout': 300,
    # email the member when a method is added or removed, backup codes are created or used, or the email address changes
    'security_emails': True,
    # days the link "Das war ich nicht" in the security emails is valid
    'not_me_days': 7,
    # name in the authenticator apps, default: ORGANISATION_NAME of juntagrico
    'totp_issuer': None,
}
```

## How the login works

| The account has | Login |
|---|---|
| no method | password |
| passkey | passkey only. The password is refused with a message to use the passkey |
| passkey and backup codes | passkey, or password and a backup code (if the passkeys are lost) |
| passkey and authenticator app | passkey, or password and a code from the app or a backup code |
| authenticator app | password and a code from the app or a backup code |

The password never works alone once an account has a method, and always together with a second factor
(authenticator app or backup code). A passkey and an authenticator app can be used together: the app is the way in on
devices without the passkey. The password and the code of the app can be phished, unlike a passkey: to allow only
passkeys and backup codes, disable the app (`'totp': False`).

- After the password, every page asks for the second factor first (`/mfa/verify/`), also the django admin.
  An account with a passkey can also confirm with the passkey there.
- Members that must use two-factor authentication (`required_for`) are sent to the page to set up a method.
- Backup codes alone don't count as method: they are removed with the last method.
- While impersonating, the methods of the impersonated member can't be changed and are not asked for.

### Password reset

- Accounts with a passkey and without a second factor get an email to contact the IT contact of juntagrico
  (`CONTACTS['technical']`) instead of the reset link.
  The page after the request looks the same for all addresses.
- Accounts with a passkey and a second factor need a code of the authenticator app or a backup code to set the new
  password. They are then logged in, after a backup code on the page to add a new passkey.
- Accounts with an authenticator app reset their password as usual, the app is still needed to log in.

## Managing the methods

A stolen session cookie must not be enough to change the login. So:

- **Fresh confirmation**: adding or removing a passkey or the authenticator app and creating backup codes need a
  confirmation of the last `confirmation_timeout` seconds (`/my/mfa/confirm/`): with a passkey or the authenticator app,
  or with the password for accounts without a method. Logging in counts as confirmation (backup codes only there).
- **The last method**: if removing a method means that the password alone is used again, the member sets a new
  password and sees a warning. Removing the last passkey while an authenticator app stays only shows a notice: the
  password is accepted again, but only with the app.
  Members that must use two-factor authentication (`required_for`) can't remove their last method, only replace it:
  set up a new one first.
- **Clean up**: backup codes are removed with the last method. Removing a method ends all other sessions of the account
  (in any session engine: a counter per account, checked by the middleware).
- **Security emails** for every change, with a link "Das war ich nicht" (signed, valid `not_me_days` days).
  After a confirmation it ends all sessions of the account, removes the added passkey or authenticator app or the new
  backup codes, resets a changed email address, and tells the IT contact (`CONTACTS['technical']`).
- **Passkey names**: a new passkey is named after the passkey manager (its AAGUID, for the most used ones) and the
  device (User-Agent), e.g. "Google Passwortmanager (Android)" or "Firefox auf Windows". Members can rename their
  passkeys without a confirmation: the name changes nothing about the login.
- **Email address**: members can't change it in juntagrico. If an admin changes it, the old address gets the security
  email.

### Lost access

In the django admin, "Zwei-Faktor-Anmeldungen" lists the methods of all accounts: number of passkeys, authenticator
app, remaining backup codes and whether two-factor authentication is required, with a filter by method and a search
by name and email. The action "Zwei-Faktor-Anmeldung zurücksetzen" removes all methods and backup codes of the
selected accounts after a confirmation: they log in with their password again (members that must use two-factor
authentication set up a new method first). It needs the permission "Kann die Zwei-Faktor-Anmeldung zurücksetzen",
the overview the permission to view.

Single methods can be deleted in "WebAuthn credentials", "TOTP devices" and "Backup-Codes" (only the number of
remaining codes is shown). Removing methods in the admin has the same consequences as when the member removes them:
all sessions of the account end, backup codes are removed with the last method, and the member gets a security email.

### Brute force protection

django-otp makes every wrong code wait longer before the next try.

[django-axes](https://github.com/jazzband/django-axes) is no dependency of juntagrico-mfa, but it is used if the
project has it (in `INSTALLED_APPS`): wrong codes count as failed logins (signal `user_login_failed`), so django-axes
locks the account like after wrong passwords, and the code page logs it out. Why a session was logged out (locked,
or ended by another session) is shown on a page of its own (`/mfa/logged-out/`): the login page of juntagrico shows
no messages, they would only appear after the next login. The password of an account with a passkey
(without a second factor) is refused with `PermissionDenied`, which django-axes also counts as failed login.

## Security notes

- **Backup codes** are stored as HMAC with `SECRET_KEY`: the database alone is not enough to find them.
  Changing `SECRET_KEY` makes them invalid, unless the old key stays in `SECRET_KEY_FALLBACKS`.
- New backup codes are kept in the session until the member confirms that they saved them (or logs out).
- **Security emails** tell the member about every added or removed method, new or used backup codes and a changed
  email address, with the link "Das war ich nicht", in case somebody else did it. The link is signed with `SECRET_KEY`;
  whoever can read the member's emails can use it, like the password reset.
- **Admins** with the permissions on "TOTP devices" can see the QR code of a member's authenticator app in the django
  admin, and could copy it. Only give these permissions to people who manage the logins.
- URLs in juntagrico's `ALWAYS_ALLOWED_URLNAMES` are reachable before the second factor too: don't add pages
  with personal data there.
- **Disabling a method** in `JUNTAGRICO_MFA` removes the protection of the accounts that use it, without notice.
- The confirmation is stored in the session: it protects against a stolen session cookie only after
  `confirmation_timeout`. Keep it short.
- **Login with juntagrico in other services** (e.g. OpenID Connect with django-oauth-toolkit): the login there goes
  through the login of juntagrico, with passkey or second factor. But juntagrico-mfa only ends the sessions in
  juntagrico (removed method, reset, "Das war ich nicht"): the sessions in the other services stay, and their tokens
  are not revoked. If these services also allow their own passwords, these bypass the second factor.

## Development

Needs a checkout of juntagrico next to this repository (`../juntagrico`), on the branch `feature/mfa-hooks`
until juntagrico 2.1.3 is released.

    python -m venv .venv
    .venv/bin/pip install -r requirements.txt
    .venv/bin/python manage.py migrate
    .venv/bin/python manage.py runserver localhost:8000

Open http://localhost:8000 (not 127.0.0.1, see passkeys above).

Tests, lint and dependency check:

    .venv/bin/python manage.py test juntagrico_mfa
    .venv/bin/ruff check --preview .
    .venv/bin/deptry .

Translations: the texts are German, like in juntagrico, translated in `juntagrico_mfa/locale` to the languages of
juntagrico (en, es, fr, it, nl, pt). After changing texts:

    cd juntagrico_mfa
    ../.venv/bin/python ../manage.py makemessages --no-location -l de -l en -l es -l fr -l it -l nl -l pt
    # translate the new entries in locale/*/LC_MESSAGES/django.po, then
    ../.venv/bin/python ../manage.py compilemessages

## Release

1. Set `__version__` in `juntagrico_mfa/__init__.py`.
2. Publish a GitHub release with the version as tag. Pre-releases (e.g. `0.1a1`) go to TestPyPI, releases to PyPI
   (trusted publishing, see `.github/workflows/python-publish.yml`).

## License

LGPL-3.0, see `LICENSE`.
