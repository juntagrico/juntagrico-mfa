from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path('admin/', admin.site.urls),
    path('impersonate/', include('impersonate.urls')),
    # before juntagrico.urls: replaces the password reset of juntagrico
    path('', include('juntagrico_mfa.urls')),
    path('', include('juntagrico.urls')),
]
