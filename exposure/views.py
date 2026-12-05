# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import IntegrityError, OperationalError
from django.db.models import Count
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .changes import exploited_cves, finding_set, latest_changes, sort_key
from .checks import CheckError, check_asset
from .forms import AssetEditForm, AssetForm
from .models import IP_VERIFIED_FOR, Asset, Finding, generate_token
from .ports import is_risky, service_name
from .ratings import RATINGS, rate
from .sample import SAMPLES, demo_asset, demo_assets, demo_user, kev_is_loaded, load_sample
from .verification import (
    CODE_LIFETIME,
    TXT_PREFIX,
    VerificationError,
    client_ip,
    domain_has_token,
    hash_code,
)

DEMO_LIFETIME = timedelta(days=1)  # reload the demo's data when it is older
HISTORY_LENGTH = 10  # how many past checks the asset page lists


def get_own_asset(request, pk):
    """Return the asset if the user owns it, otherwise 404."""
    return get_object_or_404(Asset, pk=pk, owner=request.user)


def display_findings(findings):
    """Add what a page shows: a readable kind, and the usual service for a port."""
    names = dict(Finding.Kind.choices)
    rows = []
    for ip, kind, value in findings:
        service = ""
        if kind == Finding.Kind.PORT:
            service = service_name(value) or "Unknown"
        rows.append(
            {
                "ip": ip,
                "kind": names.get(kind, kind),
                "value": value,
                "service": service,
            }
        )
    return rows


def history(asset):
    """Return the asset's recent checks, newest first, each with its rating."""
    # order_by is needed: Django drops the model's ordering when counting
    snapshots = asset.snapshots.annotate(total=Count("findings")).order_by("-taken_at")
    rows = []
    for snapshot in snapshots[:HISTORY_LENGTH]:
        rating, reason = rate(snapshot)
        rows.append({"snapshot": snapshot, "rating": rating})
    return rows


def group_findings(findings, new, exploited_ids):
    """Group sorted (ip, kind, value) findings by address, then by kind."""
    groups = []
    for ip, kind, value in findings:
        if not groups or groups[-1]["ip"] != ip:
            groups.append({"ip": ip, "ports": [], "software": [], "cves": []})
        item = {"value": value, "new": (ip, kind, value) in new}
        if kind == Finding.Kind.PORT:
            item["service"] = service_name(value) or "Unknown"
            item["risky"] = is_risky(value)
            groups[-1]["ports"].append(item)
        elif kind == Finding.Kind.SOFTWARE:
            groups[-1]["software"].append(item)
        else:
            item["exploited"] = value in exploited_ids
            groups[-1]["cves"].append(item)
    return groups


def asset_context(asset):
    """Return what the asset page shows."""
    context = {
        "asset": asset,
        "txt_name": f"{TXT_PREFIX}.{asset.value}",
        "latest": asset.snapshots.first(),
        "changes": latest_changes(asset),
        "history": history(asset),
    }
    context["rating"], context["reason"] = rate(context["latest"])
    if context["changes"]:
        context["new"] = display_findings(context["changes"]["new"])
        context["gone"] = display_findings(context["changes"]["gone"])
        context["change_count"] = len(context["new"]) + len(context["gone"])
    if context["latest"]:
        findings = sorted(finding_set(context["latest"]), key=sort_key)
        context["findings"] = display_findings(findings)
        context["exploited"] = exploited_cves(context["latest"])
        context["exploited_ids"] = {cve.cve_id for cve in context["exploited"]}
        new = set(context["changes"]["new"]) if context["changes"] else set()
        context["groups"] = group_findings(findings, new, context["exploited_ids"])
    if asset.kind == Asset.Kind.IP and asset.verified_at:
        context["verified_until"] = asset.verified_at + IP_VERIFIED_FOR
    return context


def home(request):
    """The welcome page. Logged-in users also get a short summary of their assets."""
    context = {}
    if request.user.is_authenticated:
        rows = overview_rows(Asset.objects.filter(owner=request.user))
        context = {
            "total": len(rows),
            "urgent": sum(1 for row in rows if row["rating"] in ("Critical", "High")),
            "unverified": sum(1 for row in rows if not row["asset"].is_verified),
            "changed": sum(1 for row in rows if row["change_count"]),
            # Riskiest first, so the top three are the ones to look at
            "top": [row for row in rows if row["latest"]][:3],
        }
    return render(request, "exposure/home.html", context)


def overview_rows(assets):
    """Return what the overview shows about each asset."""
    rows = []
    for asset in assets:
        latest = asset.snapshots.first()
        changes = latest_changes(asset)
        rating, reason = rate(latest)
        rows.append(
            {
                "asset": asset,
                "latest": latest,
                "rating": rating,
                "reason": reason,
                "changes": changes,
                "change_count": len(changes["new"] + changes["gone"]) if changes else 0,
                "new_count": len(changes["new"]) if changes else 0,
                "gone_count": len(changes["gone"]) if changes else 0,
            }
        )
    # Riskiest first. Assets are already in name order, and sort() keeps that
    rows.sort(key=lambda row: RATINGS.index(row["rating"]))
    return rows


def read_filters(params):
    """Return the My Assets filters from the address. Unknown values are ignored."""
    kind = params.get("kind", "")
    verified = params.get("verified", "")
    rating = params.get("rating", "")
    return {
        "q": params.get("q", "").strip()[:100],
        "kind": kind if kind in Asset.Kind.values else "",
        "verified": verified if verified in ("yes", "no") else "",
        "rating": rating if rating in RATINGS else "",
        "changed": params.get("changed") == "1",
    }


def matches(row, filters):
    """Return True if an overview row passes every filter that is set."""
    asset = row["asset"]
    if filters["q"]:
        text = f"{asset.value} {asset.label} {asset.notes}".casefold()
        if filters["q"].casefold() not in text:
            return False
    if filters["kind"] and asset.kind != filters["kind"]:
        return False
    if filters["verified"] and asset.is_verified != (filters["verified"] == "yes"):
        return False
    if filters["rating"] and row["rating"] != filters["rating"]:
        return False
    if filters["changed"] and not row["change_count"]:
        return False
    return True


def overview_page(request, assets, extra):
    """Render the overview of some assets, with the summary and filters."""
    all_rows = overview_rows(assets)
    filters = read_filters(request.GET)
    rows = [row for row in all_rows if matches(row, filters)]
    # The summary always counts every asset, so it doesn't change with the filters
    counts = []
    for rating in RATINGS:
        counts.append((rating, sum(1 for row in all_rows if row["rating"] == rating)))
    context = {
        "rows": rows,
        "total": len(all_rows),
        "counts": counts,
        "filters": filters,
        "filtered": any(filters.values()),
        "kinds": Asset.Kind.choices,
        **extra,
    }
    return render(request, "exposure/asset_list.html", context)


@login_required
def asset_list(request):
    assets = Asset.objects.filter(owner=request.user)
    return overview_page(request, assets, {"list_url": reverse("asset_list")})


@login_required
def asset_detail(request, pk):
    asset = get_own_asset(request, pk)
    return render(request, "exposure/asset_detail.html", asset_context(asset))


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
            # Save only the form's fields, so a verification or delete that
            # happens at the same moment isn't undone
            Asset.objects.filter(pk=asset.pk).update(**form.cleaned_data)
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


@login_required
@require_POST
@never_cache
def ip_verify_start(request, pk):
    """Make a one-time code and show the command that uses it."""
    asset = get_own_asset(request, pk)
    if asset.kind != Asset.Kind.IP:
        messages.error(request, "Only IP addresses can be verified this way.")
        return redirect("asset_detail", pk=asset.pk)

    code = generate_token()
    Asset.objects.filter(pk=asset.pk).update(
        callback_hash=hash_code(code),
        callback_expires_at=timezone.now() + CODE_LIFETIME,
    )

    callback_url = request.build_absolute_uri(reverse("ip_callback"))
    context = {**asset_context(asset), "callback_url": callback_url, "code": code}
    return render(request, "exposure/asset_detail.html", context)


# curl has no login or CSRF token; the secret code takes their place
@csrf_exempt
@require_POST
def ip_callback(request):
    """Verify an IP asset if the request comes from that IP address."""
    # The code is in the body, because addresses end up in server logs
    code = request.POST.get("code", "")
    asset = get_object_or_404(
        Asset,
        kind=Asset.Kind.IP,
        callback_hash=hash_code(code),
        callback_expires_at__gt=timezone.now(),
    )
    if client_ip(request) != asset.value:
        return HttpResponse(
            "This request didn't come from the asset's IP address.\n",
            status=403,
            content_type="text/plain",
        )

    # Only if this is still the current code. Clearing the hash means it can't
    # be used again
    updated = Asset.objects.filter(
        pk=asset.pk, callback_hash=asset.callback_hash
    ).update(verified_at=timezone.now(), callback_hash="", callback_expires_at=None)
    if not updated:
        raise Http404
    return HttpResponse(f"Verified {asset.value}.\n", content_type="text/plain")


@login_required
@require_POST
def asset_check(request, pk):
    asset = get_own_asset(request, pk)
    try:
        snapshot, created = check_asset(asset)
    except CheckError as error:
        messages.error(request, str(error))
    else:
        if created:
            messages.success(request, f"Checked {asset.value}.")
        else:
            messages.info(request, "Already checked in the last hour. Showing that result.")
    return redirect("asset_detail", pk=asset.pk)


def api_docs(request):
    return render(request, "exposure/api_docs.html")


@require_POST
def demo_start(request):
    """Load the demo's data if it is missing or old, then show it."""
    asset = demo_asset()
    old = asset is None or asset.created_at < timezone.now() - DEMO_LIFETIME
    # A different count means an older version of the sample, or one was deleted
    if old or demo_assets().count() != len(SAMPLES):
        try:
            load_sample(demo_user())
        except (IntegrityError, OperationalError):
            pass  # another visitor is loading it, or an admin changed the sample
    if demo_asset() is None:
        messages.error(request, "The demo isn't available right now. Please try again.")
        return redirect("home")
    return redirect("demo")


def demo(request):
    """The overview, for visitors who aren't logged in. Nothing can be changed."""
    if demo_asset() is None:
        return redirect("home")
    extra = {"demo": True, "kev_missing": not kev_is_loaded(), "list_url": reverse("demo")}
    return overview_page(request, demo_assets(), extra)


def demo_detail(request, pk):
    """A sample asset's page. Nothing can be changed."""
    if demo_asset() is None:
        return redirect("home")
    # Only the demo's samples. Anything else, such as a link from before the
    # demo was reloaded, goes back to the demo's list
    asset = demo_assets().filter(pk=pk).first()
    if asset is None:
        return redirect("demo")
    context = {
        **asset_context(asset),
        "demo": True,
        "kev_missing": not kev_is_loaded(),
    }
    return render(request, "exposure/asset_detail.html", context)
