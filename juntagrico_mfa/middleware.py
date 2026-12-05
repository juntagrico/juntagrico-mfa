from urllib.parse import urlencode

from django.contrib import messages
from django.contrib.auth import logout
from django.shortcuts import redirect
from django.urls import Resolver404, resolve, reverse
from django.utils.translation import gettext as _
from juntagrico.config import Config
from juntagrico.middleware import view_match

from juntagrico_mfa import methods, sessions


class MfaMiddleware:
    """
    0. Sessions ended by another session (juntagrico_mfa.sessions) are logged out.
    1. Accounts that logged in with their password and have a second factor must verify it first.
    2. Members that must use a second factor (setting required_for) must set it up first.

    Must be placed after django_otp.middleware.OTPMiddleware and impersonate.middleware.ImpersonateMiddleware,
    and before juntagrico.middleware.RequirePasswordChangeMiddleware.
    """
    always_allowed = {'logout', 'js-i18n', 'impersonate-stop', 'otp_webauthn:*', 'mfa-not-me'}
    verify_allowed = always_allowed | {'mfa-verify'}
    setup_allowed = always_allowed | {'mfa', 'mfa-*'}

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.check(request)
        return response or self.get_response(request)

    def check(self, request):
        user = request.user
        if user.is_authenticated and sessions.is_ended(request, getattr(request, 'impersonator', None) or user):
            logout(request)
            messages.warning(request, _('Deine Sitzung wurde beendet. Bitte melde dich neu an.'))
            return redirect('login')
        if not user.is_authenticated or getattr(request, 'impersonator', None) is not None:
            # the impersonator verified themself
            return None
        if not user.is_verified() and methods.requires_verification(user):
            if not self.allowed(request, self.verify_allowed):
                return redirect(self.url('mfa-verify', request))
        elif methods.is_required(user) and not methods.has_method(user):
            if not self.allowed(request, self.setup_allowed):
                messages.warning(request, _(
                    'Bitte richte zuerst eine Zwei-Faktor-Anmeldung ein. Sie ist für dein Konto vorgeschrieben.'
                ))
                return redirect(self.url('mfa', request))
        return None

    @staticmethod
    def url(name, request):
        return reverse(name) + '?' + urlencode({'next': request.get_full_path()})

    @staticmethod
    def allowed(request, url_names):
        try:
            match = request.resolver_match or resolve(request.path_info, urlconf=getattr(request, 'urlconf', None))
        except Resolver404:
            match = None
        return view_match(match, url_names | set(Config.always_allowed_url_names()))
