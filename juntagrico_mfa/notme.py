"""
The link "Das war ich nicht" in the security emails: signed, valid for a few days (setting not_me_days).
"""
from django.core import signing
from django.urls import reverse

from juntagrico_mfa import conf

SALT = 'juntagrico_mfa.not_me'


def make_url(member, event, **target):
    token = signing.dumps({'member': member.pk, 'event': event, **target}, salt=SALT, compress=True)
    return reverse('mfa-not-me', args=[token])


def load(token):
    try:
        return signing.loads(token, salt=SALT, max_age=conf.get('not_me_days') * 24 * 3600)
    except signing.BadSignature:
        return None
