from urllib.parse import urlencode

from django.shortcuts import redirect
from django.urls import Resolver404, resolve, reverse
from juntagrico.config import Config
from juntagrico.middleware import view_match

from juntagrico_mfa import backends, methods, sessions
from juntagrico_mfa.views import logged_out


class MfaMiddleware:
    """
    0. Sessions ended by another session (juntagrico_mfa.sessions) are logged out.
    1. Accounts with a method that logged in with their password must verify a second factor first: the code of the
       authenticator app, a backup code or a passkey. The only place that checks it: the password backends stay as
       they are, and a login with a passkey (or another backend with is_2fa_equivalent) is verified already.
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
        if not user.is_authenticated:
            return None
        impersonator = getattr(request, 'impersonator', None)
        # the account of the session: while impersonating, the one of the impersonator
        state = methods.LoginState(impersonator or user)
        if sessions.is_ended(request, state.generation):
            return logged_out(request, 'session-ended')
        if impersonator is not None:
            # the impersonator verified themself
            return None
        if state.requires_verification and not backends.is_verified(request):
            if not self.allowed(request, self.verify_allowed):
                return redirect(self.url('mfa-verify', request))
        elif not state.has_method and methods.is_required(user):
            if not self.allowed(request, self.setup_allowed):
                # the page tells why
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
