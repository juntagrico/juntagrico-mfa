"""
The second step of the login with the password: verify a second factor.
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.http import Http404
from django.shortcuts import redirect, render
from django.utils.translation import gettext as _, gettext_lazy, ngettext
from django_otp import login as otp_login
from juntagrico.config import Config

from juntagrico_mfa import attempts, backends, mailer, methods, reauth
from juntagrico_mfa.forms import THROTTLED, CodeForm, PasswordConfirmForm
from juntagrico_mfa.models import BackupCodeDevice
from juntagrico_mfa import views
from juntagrico_mfa.views import safe_next

LOCKED = gettext_lazy('Zu viele falsche Versuche. Bitte versuche es später nochmals.')


def second_factor_devices(user):
    devices = []
    if methods.has_totp(user):
        devices += list(methods.totp_devices(user))
    if methods.has_backup_codes(user):
        devices.append(methods.backup_code_device(user))
    return devices


class Throttled(Exception):
    pass


def verify_code(user, code, devices=None):
    """
    The device that accepts the code (an authenticator app or a backup code), if any.
    Raises Throttled, if all devices wait after wrong codes (exponential back-off of django-otp).
    """
    if devices is None:
        devices = second_factor_devices(user)
    with transaction.atomic():
        # lock the devices against parallel attempts
        devices = [type(device).objects.select_for_update().get(pk=device.pk) for device in devices]
        allowed = [device for device in devices if device.verify_is_allowed()[0]]
        if devices and not allowed:
            raise Throttled()
        for device in allowed:
            if device.verify_token(code):
                return device
    return None


@login_required
def verify(request):
    user = request.user
    next_url = safe_next(request, 'home')
    if backends.is_verified(request) or not methods.requires_verification(user):
        return redirect(next_url)
    form = CodeForm(request.POST or None)
    if form.is_valid():
        if attempts.is_locked(request, user):
            return locked_out(request)
        try:
            device = verify_code(user, form.cleaned_data['code'])
        except Throttled:
            form.add_error('code', THROTTLED)
            device = False
        if device:
            otp_login(request, device)
            reauth.mark(request)
            if isinstance(device, BackupCodeDevice):
                mailer.security_notice(user.member, 'backup_code_used')
                remaining = device.remaining
                messages.warning(request, ngettext(
                    'Du hast dich mit einem Backup-Code angemeldet. Es bleibt noch {count} Code.',
                    'Du hast dich mit einem Backup-Code angemeldet. Es bleiben noch {count} Codes.',
                    remaining,
                ).format(count=remaining))
            return redirect(next_url)
        if device is None:
            attempts.failed(request, user)
            form.add_error('code', _('Der Code stimmt nicht.'))
        if attempts.is_locked(request, user):
            return locked_out(request)
    return render(request, 'juntagrico_mfa/verify.html', {
        'form': form,
        'next': next_url,
        'has_totp': methods.has_totp(user),
        'has_backup_codes': methods.has_backup_codes(user),
        'has_passkey': methods.has_passkey(user),
        'contact': Config.contacts('technical'),
    })


def locked_out(request):
    return views.logged_out(request, 'locked')


LOGGED_OUT = {
    'locked': ('danger', LOCKED),
    'session-ended': ('warning', gettext_lazy('Deine Sitzung wurde beendet. Bitte melde dich neu an.')),
}


def logged_out(request, reason):
    """Why the session was logged out"""
    if reason not in LOGGED_OUT:
        raise Http404
    level, message = LOGGED_OUT[reason]
    return render(request, 'juntagrico_mfa/logged_out.html', {'level': level, 'message': message})


@login_required
def confirm(request):
    """
    Fresh confirmation before a change of the login: with the authenticator app or a passkey,
    or with the password for accounts without a method. Backup codes only count at the login.
    """
    user = request.user
    next_url = safe_next(request, 'mfa')
    if reauth.is_fresh(request):
        return redirect(next_url)
    has_method = methods.has_method(user)
    has_totp = methods.has_totp(user)
    form = None
    if has_totp:
        form = CodeForm(request.POST or None)
    elif not has_method:
        form = PasswordConfirmForm(request.POST or None)
    if form is not None and form.is_valid():
        if attempts.is_locked(request, user):
            return locked_out(request)
        if has_totp:
            try:
                ok = verify_code(user, form.cleaned_data['code'], list(methods.totp_devices(user))) is not None
            except Throttled:
                form.add_error('code', THROTTLED)
                ok = None
        else:
            ok = user.check_password(form.cleaned_data['password'])
        if ok:
            reauth.mark(request, factor=has_method)
            return redirect(next_url)
        if ok is False:
            attempts.failed(request, user)
            field = 'code' if has_totp else 'password'
            form.add_error(field, _('Der Code stimmt nicht.') if has_totp else _('Das Passwort stimmt nicht.'))
        if attempts.is_locked(request, user):
            return locked_out(request)
    return render(request, 'juntagrico_mfa/confirm.html', {
        'form': form,
        'next': next_url,
        'has_totp': has_totp,
        'has_passkey': methods.has_passkey(user),
        'has_method': has_method,
    })
