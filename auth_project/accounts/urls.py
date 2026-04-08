from django.urls import path
from .views import (
    RegisterView, LoginView, 
    signup_view, login_view, home_view, 
    verify_email_view, forgot_password_view, reset_password_view
)

urlpatterns = [
    # UI Pages
    path('', home_view, name='home'),
    path('signup/', signup_view, name='signup'),
    path('login/', login_view, name='login'),
    path('verify/<uid>/<token>/', verify_email_view, name='verify-email'),
    path('forgot-password/', forgot_password_view, name='forgot-password'),
    path('reset-password/<uid>/<token>/', reset_password_view, name='reset-password'),

    # API Endpoints
    path('api/register/', RegisterView.as_view()),
    path('api/login/', LoginView.as_view()),
]