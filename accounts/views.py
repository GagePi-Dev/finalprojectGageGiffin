# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST
from rest_framework.authtoken.models import Token

from .forms import RegisterForm


def register(request):
    if request.user.is_authenticated:
        return redirect("home")

    if request.method == "POST":
        form = RegisterForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, f"Welcome to Attack Surface Monitor, {user.username}!")
            return redirect("home")
    else:
        form = RegisterForm()

    return render(request, "accounts/register.html", {"form": form})


@login_required
@never_cache
def api_token(request):
    """Create or replace the user's API token and show it once."""
    context = {}
    if request.method == "POST":
        with transaction.atomic():  # replace the old token, or change nothing
            Token.objects.filter(user=request.user).delete()
            context["key"] = Token.objects.create(user=request.user).key
    context["has_token"] = Token.objects.filter(user=request.user).exists()
    return render(request, "accounts/token.html", context)


@login_required
@require_POST
def api_token_delete(request):
    Token.objects.filter(user=request.user).delete()
    messages.success(request, "Your API token was deleted.")
    return redirect("api_token")
