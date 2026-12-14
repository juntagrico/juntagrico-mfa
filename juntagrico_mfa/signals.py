from django.contrib.auth.signals import user_logged_in
from django.db.models.signals import post_save, pre_save
from django.dispatch import receiver
from juntagrico.entity.member import Member

from juntagrico_mfa import backends, mailer, methods, reauth, sessions


@receiver(user_logged_in)
def logged_in(sender, request, user, **kwargs):
    if request is None or not hasattr(request, 'session'):
        return
    sessions.start(request, user)
    # the password (the login with a method confirms the method afterwards), or a backend that counts as two factors
    reauth.mark(request, factor=backends.is_2fa_equivalent(getattr(user, 'backend', None)))


OLD_EMAIL = '_juntagrico_mfa_old_email'


@receiver(pre_save, sender=Member)
def remember_email(sender, instance, raw=False, **kwargs):
    # other receivers may save the member again before the first post_save: keep the address before the first save
    if instance.pk and not raw and not hasattr(instance, OLD_EMAIL):
        setattr(instance, OLD_EMAIL, Member.objects.filter(pk=instance.pk).values_list('email', flat=True).first())


@receiver(post_save, sender=Member)
def email_changed(sender, instance, created, raw=False, **kwargs):
    old_email = instance.__dict__.pop(OLD_EMAIL, None)
    if getattr(instance, '_juntagrico_mfa_skip_notice', False):
        instance._juntagrico_mfa_skip_notice = False
        return
    if created or not old_email or old_email.lower() == (instance.email or '').lower():
        return
    if methods.has_method(instance.user):
        # to the old address: whoever changed it, can read the new one
        mailer.security_notice(instance, 'email_changed', instance.email, to=old_email, old_email=old_email)
