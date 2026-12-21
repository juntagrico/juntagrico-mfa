"""
Failed code inputs count as failed logins: django-axes (if installed) locks the account like after wrong passwords.
django-axes listens to the signal user_login_failed, so this works with any tool that does.
"""
from django.apps import apps
from django.contrib.auth.signals import user_login_failed


def credentials(user):
    member = getattr(user, 'member', None)
    return {'username': member.email if member is not None else user.get_username()}


def is_locked(request, user):
    if not apps.is_installed('axes'):
        return False
    from axes.handlers.proxy import AxesProxyHandler
    return not AxesProxyHandler.is_allowed(request, credentials(user))


def failed(request, user):
    user_login_failed.send(sender=__name__, credentials=credentials(user), request=request)
