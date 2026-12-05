"""
Fresh confirmation for changes of the login: a session alone (e.g. a stolen session cookie) can not change the login.

Accounts with a method confirm with a passkey or the authenticator app, accounts without with their password.
Logging in counts as a confirmation of the same strength.
"""
import time
from functools import wraps
from urllib.parse import urlencode

from django.contrib import messages
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.translation import gettext as _

from juntagrico_mfa import conf, methods

SESSION_KEY = 'juntagrico_mfa_confirmed'


def mark(request, factor=True):
    """The member confirmed right now: with a second factor (factor=True) or only with the password"""
    request.session[SESSION_KEY] = {'at': time.time(), 'factor': factor}


def forget(request):
    request.session.pop(SESSION_KEY, None)


def is_fresh(request):
    confirmed = request.session.get(SESSION_KEY)
    if not confirmed or time.time() - confirmed.get('at', 0) > conf.get('confirmation_timeout'):
        return False
    # an account with a method must confirm with a method
    return confirmed.get('factor', False) or not methods.has_method(request.user)


def url(next_url):
    return reverse('mfa-confirm') + '?' + urlencode({'next': next_url})


def required(next_name='mfa'):
    """
    Decorator for views that change the login. Without a fresh confirmation, asks for it and returns to the page
    next_name afterwards (a POST can not be repeated after the confirmation).
    """
    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if not is_fresh(request):
                messages.info(request, _('Bitte bestätige zuerst, dass du es bist.'))
                next_url = request.get_full_path() if request.method == 'GET' else reverse(next_name)
                return redirect(url(next_url))
            return view(request, *args, **kwargs)
        return wrapper
    return decorator
