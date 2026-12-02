"""
The second step of the login with the password: verify a second factor.
"""
from django.contrib import messages
from django.contrib.auth import logout
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.shortcuts import redirect, render
from django.utils.translation import gettext as _, gettext_lazy, ngettext
from django_otp import login as otp_login

from juntagrico_mfa import attempts, mailer, methods
from juntagrico_mfa.forms import THROTTLED, CodeForm
from juntagrico_mfa.models import BackupCodeDevice
from juntagrico_mfa.views import safe_next

LOCKED = gettext_lazy('Zu viele falsche Versuche. Bitte versuche es später nochmals.')


def second_factor_devices(user):
    devices = []
    if methods.has_totp(user):
        devices += list(methods.totp_devices(user))
    if methods.has_backup_codes(user):
        devices.append(methods.backup_code_device(user))
    return devices


def verify_code(user, code):
    """
    The device that accepts the code (an authenticator app or a backup code), if any.
    Raises Throttled, if all devices wait after wrong codes (exponential back-off of django-otp).
    """
    with transaction.atomic():
        # lock the devices against parallel attempts
        devices = [type(device).objects.select_for_update().get(pk=device.pk) for device in second_factor_devices(user)]
        allowed = [device for device in devices if device.verify_is_allowed()[0]]
        if devices and not allowed:
            raise Throttled()
        for device in allowed:
            if device.verify_token(code):
                return device
    return None


class Throttled(Exception):
    pass


@login_required
def verify(request):
    user = request.user
    next_url = safe_next(request, 'home')
    if user.is_verified() or not methods.requires_verification(user):
        return redirect(next_url)
    form = CodeForm(request.POST or None)
    if form.is_valid():
        if attempts.is_locked(request, user):
            logout(request)
            messages.error(request, LOCKED)
            return redirect('login')
        try:
            device = verify_code(user, form.cleaned_data['code'])
        except Throttled:
            form.add_error('code', THROTTLED)
            device = False
        if device:
            otp_login(request, device)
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
            logout(request)
            messages.error(request, LOCKED)
            return redirect('login')
    return render(request, 'juntagrico_mfa/verify.html', {
        'form': form,
        'next': next_url,
        'has_totp': methods.has_totp(user),
        'has_backup_codes': methods.has_backup_codes(user),
        'has_passkey': methods.has_passkey(user),
    })
