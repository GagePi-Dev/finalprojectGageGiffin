# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from .forms import AssetEditForm, AssetForm
from .models import Asset
from .verification import TXT_PREFIX, VerificationError, domain_has_token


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
    context = {"asset": asset, "txt_name": f"{TXT_PREFIX}.{asset.value}"}
    return render(request, "exposure/asset_detail.html", context)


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


@login_required
@require_POST
def asset_verify(request, pk):
    asset = get_own_asset(request, pk)
    if asset.kind != Asset.Kind.DOMAIN:
        messages.error(request, "Only domains can be verified this way.")
        return redirect("asset_detail", pk=asset.pk)

    try:
        found = domain_has_token(asset.value, asset.verify_token)
    except VerificationError as error:
        messages.error(request, f"{error} Try again later.")
        return redirect("asset_detail", pk=asset.pk)

    if found:
        # Update only this column: the asset may have been edited or deleted
        # while the lookup was running
        Asset.objects.filter(pk=asset.pk).update(verified_at=timezone.now())
        messages.success(request, f"Verified {asset.value}.")
    else:
        messages.error(request, "The TXT record wasn't found, or its value doesn't match.")
    return redirect("asset_detail", pk=asset.pk)
