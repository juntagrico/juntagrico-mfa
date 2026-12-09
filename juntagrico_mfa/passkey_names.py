"""
Names of the passkeys: given at the setup, the member can rename them.
From the passkey manager (AAGUID of the authenticator) and the device (User-Agent of the browser),
e.g. "Google Passwortmanager (Android)" or "Firefox auf Windows".
"""
import re

from django.utils.translation import gettext as _, gettext_lazy

# The most used passkey managers, from https://github.com/passkeydeveloper/passkey-authenticator-aaguids
# Security keys and some passkey managers send no AAGUID (zeros): their name comes from the browser.
PROVIDERS = {
    'fbfc3007-154e-4ecc-8c0b-6e020557d7bd': gettext_lazy('Apple Passwörter'),
    'dd4ec289-e01d-41c9-bb89-70fa845d4bf2': gettext_lazy('Apple Passwörter'),
    'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4': gettext_lazy('Google Passwortmanager'),
    'adce0002-35bc-c60a-648b-0b25f1f05503': 'Chrome',
    'b5397666-4885-aa6b-cebf-e52262a439a2': 'Chromium',
    '771b48fd-d3d4-4f74-9232-fc157ab0507a': 'Edge',
    '08987058-cadc-4b81-b6e1-30de50dcbe96': 'Windows Hello',
    '9ddd1817-af5a-4672-a2b9-3e3dd95000a9': 'Windows Hello',
    '6028b017-b1d4-4c02-b4b3-afcdafc96bb2': 'Windows Hello',
    'd3452668-01fd-4c12-926c-83a4204853aa': 'Microsoft Password Manager',
    '53414d53-554e-4700-0000-000000000000': 'Samsung Pass',
    'bada5566-a7aa-401f-bd96-45619a55120d': '1Password',
    'd548826e-79b4-db40-a3d8-11116f7e8349': 'Bitwarden',
    '531126d6-e717-415c-9320-3d9aa6981239': 'Dashlane',
    '50726f74-6f6e-5061-7373-50726f746f6e': 'Proton Pass',
    'b84e4048-15dc-4dd0-8640-f4f60813c8af': 'NordPass',
    '0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6': 'Keeper',
    'b78a0a55-6ef8-d246-a042-ba0f6d55050c': 'LastPass',
    'f3809540-7f14-49c1-a8b3-8f813b225541': 'Enpass',
    'fdb141b2-5d84-443e-8a35-4698c205a502': 'KeePassXC',
    'eaecdef2-1c31-5634-8639-f1cbd9c00a08': 'KeePassDX',
}

# first match wins: Edge and Opera also send "Chrome", Chrome also sends "Safari", iPads may send "Macintosh"
BROWSERS = [('Edg', 'Edge'), ('OPR', 'Opera'), ('Firefox', 'Firefox'), ('FxiOS', 'Firefox'),
            ('CriOS', 'Chrome'), ('Chrome', 'Chrome'), ('Safari', 'Safari')]
SYSTEMS = [('iPhone', 'iPhone'), ('iPad', 'iPad'), ('Android', 'Android'), ('Windows', 'Windows'),
           ('Macintosh', 'macOS'), ('CrOS', 'ChromeOS'), ('Linux', 'Linux')]

MAX_LENGTH = 64  # Device.name of django-otp


def provider(aaguid):
    name = PROVIDERS.get((aaguid or '').lower())
    return str(name) if name else ''


def first_match(user_agent, candidates):
    return next((name for token, name in candidates if re.search(rf'\b{token}\b', user_agent)), '')


def default_name(aaguid, user_agent, existing=()):
    """A name for a new passkey, different from the existing names of the member"""
    user_agent = user_agent or ''
    manager = provider(aaguid)
    browser = first_match(user_agent, BROWSERS)
    system = first_match(user_agent, SYSTEMS)
    if manager and system:
        name = f'{manager} ({system})'
    elif manager:
        name = manager
    elif browser and system:
        name = _('{browser} auf {system}').format(browser=browser, system=system)
    else:
        name = browser or system or _('Passkey')
    name = name[:MAX_LENGTH]
    # e.g. two passkeys with Windows Hello: "Windows Hello (Windows) 2"
    unique, number = name, 1
    while unique in existing:
        number += 1
        suffix = f' {number}'
        unique = name[:MAX_LENGTH - len(suffix)] + suffix
    return unique


def display_name(passkey):
    """Passkeys set up before the names: the passkey manager, if known"""
    return passkey.name or provider(passkey.aaguid) or _('Passkey')
