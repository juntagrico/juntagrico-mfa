from django.contrib import messages
from django.contrib.auth import logout
from django.shortcuts import redirect
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext_lazy as _

IMPERSONATING = _('Die Anmeldung kann nicht im Namen von jemand anderem geändert werden.')


def is_impersonating(request):
    return getattr(request, 'impersonator', None) is not None


def refuse_impersonating(request):
    """Shows an error and returns True while impersonating"""
    if is_impersonating(request):
        messages.error(request, IMPERSONATING)
        return True
    return False


def safe_next(request, default):
    next_url = request.POST.get('next') or request.GET.get('next')
    if next_url and url_has_allowed_host_and_scheme(
        next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return next_url
    return default


def logged_out(request, reason):
    """
    Logs out and explains why on a page of its own (views.verify.logged_out):
    the login page of juntagrico shows no messages, a message would only appear after the next login.
    """
    logout(request)
    return redirect('mfa-logged-out', reason=reason)
