from django import template

from juntagrico_mfa import conf, methods, passkey_names
from juntagrico_mfa.views import is_impersonating

register = template.Library()


@register.filter
def passkey_name(passkey):
    return passkey_names.display_name(passkey)


@register.simple_tag
def passkey_enabled():
    return methods.enabled(methods.PASSKEY)


@register.simple_tag
def mfa_enabled():
    return methods.any_enabled()


@register.simple_tag(takes_context=True)
def has_mfa_method(context):
    request = context.get('request')
    return request is not None and methods.has_method(request.user)


@register.simple_tag(takes_context=True)
def password_replaced(context):
    """None, or with which second factor the account can still use the password"""
    request = context.get('request')
    if request is None or not methods.password_replaced(request.user):
        return None
    if methods.has_totp(request.user):
        return 'with_totp'
    return 'with_backup_codes' if methods.has_backup_codes(request.user) else 'unused'


@register.simple_tag(takes_context=True)
def show_mfa_invitation(context):
    request = context.get('request')
    if request is None or not request.user.is_authenticated:
        return False
    return (
        methods.any_enabled()
        and conf.get('invitation')
        and not request.session.get('juntagrico_mfa_invitation_dismissed')
        and not is_impersonating(request)
        and not methods.has_method(request.user)
    )
