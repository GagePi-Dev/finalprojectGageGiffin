# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from .forms import AssetEditForm, AssetForm
from .models import Asset


def get_own_asset(request, pk):
    """Return the asset if the user owns it, otherwise 404."""
    return get_object_or_404(Asset, pk=pk, owner=request.user)


def home(request):
    return render(request, "exposure/home.html")


@login_required
def asset_list(request):
    assets = Asset.objects.filter(owner=request.user)
    return render(request, "exposure/asset_list.html", {"assets": assets})


@login_required
def asset_detail(request, pk):
    asset = get_own_asset(request, pk)
    return render(request, "exposure/asset_detail.html", {"asset": asset})


@login_required
def asset_create(request):
    if request.method == "POST":
        form = AssetForm(request.POST, owner=request.user)
        if form.is_valid():
            asset = form.save(commit=False)
            asset.owner = request.user
            asset.save()
            messages.success(request, f"Added {asset.value}.")
            return redirect("asset_detail", pk=asset.pk)
    else:
        form = AssetForm(owner=request.user)

    return render(request, "exposure/asset_form.html", {"form": form})


@login_required
def asset_edit(request, pk):
    asset = get_own_asset(request, pk)
    if request.method == "POST":
        form = AssetEditForm(request.POST, instance=asset)
        if form.is_valid():
            form.save()
            messages.success(request, f"Updated {asset.value}.")
            return redirect("asset_detail", pk=asset.pk)
    else:
        form = AssetEditForm(instance=asset)

    return render(request, "exposure/asset_form.html", {"form": form, "asset": asset})


@login_required
@require_POST
def asset_delete(request, pk):
    asset = get_own_asset(request, pk)
    value = asset.value
    asset.delete()
    messages.success(request, f"Deleted {value}.")
    return redirect("asset_list")
