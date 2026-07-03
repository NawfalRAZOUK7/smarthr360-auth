"""URL configuration for the smarthr360-auth identity service."""

from django.contrib import admin
from django.urls import include, path
from drf_spectacular.views import (
    SpectacularAPIView,
    SpectacularRedocView,
    SpectacularSwaggerView,
)

from .views import healthz, jwks, public_key

urlpatterns = [
    # Prometheus metrics (observability)
    path('', include('django_prometheus.urls')),
    path('admin/', admin.site.urls),

    # Service endpoints
    path('healthz/', healthz, name='healthz'),
    path('.well-known/jwt-public-key.pem', public_key, name='jwt-public-key'),
    path('.well-known/jwks.json', jwks, name='jwks'),

    # API documentation
    path('api/schema/', SpectacularAPIView.as_view(), name='schema'),
    path('docs/', SpectacularSwaggerView.as_view(url_name='schema'), name='swagger-ui'),
    path('redoc/', SpectacularRedocView.as_view(url_name='schema'), name='redoc'),

    # Identity API
    path('api/auth/', include('accounts.urls')),
]
