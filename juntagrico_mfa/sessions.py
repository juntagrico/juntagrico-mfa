"""
End the other sessions of an account, e.g. after a passkey was removed: a stolen session cookie stops working.
"""
from django.db.models import F

from juntagrico_mfa.models import SessionGeneration

SESSION_KEY = 'juntagrico_mfa_session_generation'


def current(user):
    return SessionGeneration.objects.filter(user=user).values_list('generation', flat=True).first() or 0


def start(request, user):
    """A new session (login) belongs to the current generation"""
    request.session[SESSION_KEY] = current(user)


def is_ended(request, generation):
    """
    The session belongs to an older generation than the current one of its user (methods.LoginState).
    Sessions from before the installation join the current one.
    """
    if SESSION_KEY not in request.session:
        request.session[SESSION_KEY] = generation
        return False
    return request.session[SESSION_KEY] < generation


def end_all(user):
    SessionGeneration.objects.get_or_create(user=user)
    SessionGeneration.objects.filter(user=user).update(generation=F('generation') + 1)


def end_others(request):
    """Ends all sessions of the user except this one"""
    end_all(request.user)
    start(request, request.user)
