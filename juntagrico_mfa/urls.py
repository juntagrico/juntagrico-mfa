"""
Include before juntagrico.urls: the password reset replaces the one of juntagrico (same URLs).
"""
from django.urls import include, path
from django.views.i18n import JavaScriptCatalog

from juntagrico_mfa.views import manage, notme, passkeys, reset, verify

# The WebAuthn ceremonies. The namespace must be otp_webauthn: the template tags of django-otp-webauthn reverse it.
passkey_urlpatterns = ([
    path('registration/begin/', passkeys.BeginCredentialRegistrationView.as_view(),
         name='credential-registration-begin'),
    path('registration/complete/', passkeys.CompleteCredentialRegistrationView.as_view(),
         name='credential-registration-complete'),
    path('authentication/begin/', passkeys.BeginCredentialAuthenticationView.as_view(),
         name='credential-authentication-begin'),
    path('authentication/complete/', passkeys.CompleteCredentialAuthenticationView.as_view(),
         name='credential-authentication-complete'),
    path('jsi18n/', JavaScriptCatalog.as_view(packages=['django_otp_webauthn']), name='js-i18n-catalog'),
], 'otp_webauthn')

urlpatterns = [
    path('mfa/passkeys/', include(passkey_urlpatterns)),
    path('mfa/verify/', verify.verify, name='mfa-verify'),
    path('mfa/logged-out/<slug:reason>/', verify.logged_out, name='mfa-logged-out'),
    path('mfa/not-me/<str:token>/', notme.not_me, name='mfa-not-me'),
    path('my/mfa/confirm/', verify.confirm, name='mfa-confirm'),
    path('my/mfa/', manage.overview, name='mfa'),
    path('my/mfa/app/', manage.totp_setup, name='mfa-totp-setup'),
    path('my/mfa/app/delete/', manage.totp_delete, name='mfa-totp-delete'),
    path('my/mfa/passkeys/<int:passkey_id>/delete/', manage.passkey_delete, name='mfa-passkey-delete'),
    path('my/mfa/passkeys/<int:passkey_id>/rename/', manage.passkey_rename, name='mfa-passkey-rename'),
    path('my/mfa/backup-codes/', manage.backup_codes, name='mfa-backup-codes'),
    path('my/mfa/invitation/dismiss/', manage.invitation_dismiss, name='mfa-invitation-dismiss'),
    path('accounts/password_reset/', reset.PasswordResetView.as_view(), name='password_reset'),
    path('accounts/reset/<uidb64>/<token>/', reset.PasswordResetConfirmView.as_view(), name='password_reset_confirm'),
]
