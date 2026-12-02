"""
The page "Anmeldung & Sicherheit" of the member: set up and remove the methods.
"""
from base64 import b32encode
from functools import wraps
from urllib.parse import quote, urlencode

import segno
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.safestring import mark_safe
from django.utils.translation import gettext as _
from django.views.decorators.http import require_POST
from django_otp import login as otp_login
from django_otp.plugins.otp_totp.models import TOTPDevice
from juntagrico.config import Config
from juntagrico.view_decorators import highlighted_menu

from juntagrico_mfa import conf, mailer, methods
from juntagrico_mfa.forms import BackupCodesConfirmForm, CodeForm
from juntagrico_mfa.models import BackupCodeDevice, generate_code
from juntagrico_mfa.views import is_impersonating, refuse_impersonating, safe_next

PENDING_CODES_KEY = 'juntagrico_mfa_pending_backup_codes'


def method_required(method):
    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if not methods.enabled(method):
                raise Http404
            return view(request, *args, **kwargs)
        return wrapper
    return decorator


@login_required
@highlighted_menu('membership')
def overview(request):
    user = request.user
    backup_device = methods.backup_code_device(user)
    return render(request, 'juntagrico_mfa/overview.html', {
        'totp_enabled': methods.enabled(methods.TOTP),
        'passkey_enabled': methods.enabled(methods.PASSKEY),
        'backup_codes_enabled': methods.enabled(methods.BACKUP_CODES),
        'totp_devices': methods.totp_devices(user),
        'passkeys': methods.passkeys(user).order_by('created_at'),
        'backup_codes_remaining': backup_device.remaining if backup_device else None,
        'has_method': methods.has_method(user),
        'required': methods.is_required(user),
        'passkey_replaces_password': conf.get('passkey_replaces_password'),
        'contact': Config.contacts('technical'),
        'impersonating': is_impersonating(request),
    })


def totp_url(device, user):
    issuer = (conf.get('totp_issuer') or Config.organisation_name()).replace(':', '')
    label = f'{issuer}:{user.member.email}'
    params = urlencode({
        'secret': b32encode(device.bin_key).decode(),
        'issuer': issuer,
        'algorithm': 'SHA1',
        'digits': device.digits,
        'period': device.step,
    }, quote_via=quote)
    return f'otpauth://totp/{quote(label)}?{params}'


@login_required
@method_required(methods.TOTP)
@highlighted_menu('membership')
def totp_setup(request):
    if refuse_impersonating(request) or methods.has_totp(request.user):
        return redirect('mfa')
    device = TOTPDevice.objects.filter(user=request.user, confirmed=False).first()
    if device is None:
        device = TOTPDevice.objects.create(user=request.user, name=_('Authenticator-App'), confirmed=False)
    form = CodeForm(request.POST or None)
    if form.is_valid():
        if device.verify_token(form.cleaned_data['code']):
            device.confirmed = True
            device.save()
            otp_login(request, device)
            mailer.security_notice(request.user.member, 'totp_added')
            messages.success(request, _('Die Authenticator-App ist eingerichtet.'))
            return after_first_method(request)
        form.add_error('code', _('Der Code stimmt nicht. Prüfe die Uhrzeit deines Geräts und versuche es nochmals.'))
    url = totp_url(device, request.user)
    return render(request, 'juntagrico_mfa/totp_setup.html', {
        'form': form,
        'qr_code': mark_safe(segno.make(url, error='m').svg_inline(scale=5)),  # noqa: S308 generated SVG
        'secret': b32encode(device.bin_key).decode(),
    })


def after_first_method(request):
    """Offer backup codes, after a method was set up"""
    if methods.enabled(methods.BACKUP_CODES) and not methods.has_backup_codes(request.user):
        request.session[PENDING_CODES_KEY] = [generate_code() for _ in range(conf.get('backup_code_count'))]
        return redirect('mfa-backup-codes')
    return redirect('mfa')


@login_required
@require_POST
@method_required(methods.TOTP)
def totp_delete(request):
    if not refuse_impersonating(request):
        deleted, _deleted = TOTPDevice.objects.filter(user=request.user, confirmed=True).delete()
        TOTPDevice.objects.filter(user=request.user).delete()
        methods.remove_backup_codes_without_method(request.user)
        if deleted:
            mailer.security_notice(request.user.member, 'totp_removed')
        messages.success(request, _('Die Authenticator-App wurde entfernt.'))
    return redirect('mfa')


@login_required
@require_POST
@method_required(methods.PASSKEY)
def passkey_delete(request, passkey_id):
    if not refuse_impersonating(request):
        passkey = get_object_or_404(methods.passkeys(request.user), pk=passkey_id)
        passkey.delete()
        methods.remove_backup_codes_without_method(request.user)
        mailer.security_notice(request.user.member, 'passkey_removed', passkey.name)
        messages.success(request, _('Passkey gelöscht'))
    return redirect('mfa')


@login_required
@method_required(methods.BACKUP_CODES)
@highlighted_menu('membership')
def backup_codes(request):
    """
    New codes are shown once and only saved (hashed), when the member confirms that they saved them.
    """
    if refuse_impersonating(request) or not methods.has_method(request.user):
        return redirect('mfa')
    pending = request.session.get(PENDING_CODES_KEY)
    action = request.POST.get('action')
    form = BackupCodesConfirmForm(request.POST if action == 'confirm' else None)
    if action == 'generate':
        request.session[PENDING_CODES_KEY] = [generate_code() for _ in range(conf.get('backup_code_count'))]
        return redirect('mfa-backup-codes')
    if action == 'cancel':
        request.session.pop(PENDING_CODES_KEY, None)
        return redirect('mfa')
    if action == 'confirm' and pending and form.is_valid():
        device = BackupCodeDevice.objects.filter(user=request.user).first() or BackupCodeDevice(
            user=request.user, name=_('Backup-Codes'))
        device.set_codes(pending)
        del request.session[PENDING_CODES_KEY]
        mailer.security_notice(request.user.member, 'backup_codes_created')
        messages.success(request, _('Die Backup-Codes sind gespeichert. Jeder Code funktioniert nur einmal.'))
        return redirect('mfa')
    device = methods.backup_code_device(request.user)
    return render(request, 'juntagrico_mfa/backup_codes.html', {
        'pending': pending,
        'form': form,
        'remaining': device.remaining if device else None,
    })


@login_required
@require_POST
def invitation_dismiss(request):
    # ask again after the next login
    request.session['juntagrico_mfa_invitation_dismissed'] = True
    return redirect(safe_next(request, 'home'))
