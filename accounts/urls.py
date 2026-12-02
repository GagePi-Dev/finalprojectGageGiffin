# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.contrib.auth import views as auth_views
from django.urls import path

from . import views
from .forms import LoginForm

urlpatterns = [
    path("register/", views.register, name="register"),
    path(
        "login/",
        auth_views.LoginView.as_view(
            authentication_form=LoginForm,
        ),
        name="login",
    ),
    path("token/", views.api_token, name="api_token"),
    path("token/delete/", views.api_token_delete, name="api_token_delete"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),
]
