# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

"""The REST API. Settings require a token for every view here."""

from datetime import timedelta

from django.utils import timezone
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .changes import changes_since, exploited_cves, finding_set, sort_key
from .checks import CheckError, check_asset
from .forms import AssetEditForm, AssetForm
from .models import Asset, Finding
from .ports import service_name
from .ratings import rate
from .views import get_own_asset

MAX_DAYS = 365


def finding_data(finding):
    ip, kind, value = finding
    service = service_name(value) if kind == Finding.Kind.PORT else ""
    return {"ip": ip, "kind": kind, "value": value, "service": service}


def snapshot_findings(snapshot):
    return [finding_data(f) for f in sorted(finding_set(snapshot), key=sort_key)]


def asset_data(asset):
    latest = asset.snapshots.first()
    rating, reason = rate(latest)
    return {
        "id": asset.pk,
        "kind": asset.kind,
        "value": asset.value,
        "label": asset.label,
        "notes": asset.notes,
        "verified": asset.is_verified,
        "last_check": latest.taken_at if latest else None,
        "rating": rating,
        "reason": reason,
    }


def form_errors(form):
    errors = {field: [str(e) for e in found] for field, found in form.errors.items()}
    return Response({"errors": errors}, status=400)


def read_text_fields(request):
    """Return the request's fields, or None unless it's an object of text values."""
    try:
        data = request.data
    except RecursionError:  # JSON nested thousands of levels deep
        return None
    if not isinstance(data, dict):
        return None
    if not all(isinstance(value, str) for value in data.values()):
        return None
    return data


def not_text_fields():
    return Response({"error": "Send an object whose values are all text."}, status=400)


@api_view(["GET", "POST"])
def asset_list(request):
    if request.method == "POST":
        data = read_text_fields(request)
        if data is None:
            return not_text_fields()
        form = AssetForm(data, owner=request.user)
        if not form.is_valid():
            return form_errors(form)
        asset = form.save(commit=False)
        asset.owner = request.user
        asset.save()
        return Response(asset_data(asset), status=201)

    assets = Asset.objects.filter(owner=request.user)
    return Response([asset_data(asset) for asset in assets])


@api_view(["GET", "PUT", "DELETE"])
def asset_detail(request, pk):
    asset = get_own_asset(request, pk)
    if request.method == "DELETE":
        asset.delete()
        return Response(status=204)

    if request.method == "PUT":
        data = read_text_fields(request)
        if data is None:
            return not_text_fields()
        # This form only has label and notes, so nothing else can be changed
        form = AssetEditForm(data, instance=asset)
        if not form.is_valid():
            return form_errors(form)
        Asset.objects.filter(pk=asset.pk).update(**form.cleaned_data)
        asset = get_own_asset(request, pk)

    data = asset_data(asset)
    latest = asset.snapshots.first()
    data["findings"] = snapshot_findings(latest) if latest else []
    return Response(data)


@api_view(["GET"])
def asset_snapshots(request, pk):
    asset = get_own_asset(request, pk)
    return Response(
        [
            {"id": snapshot.pk, "taken_at": snapshot.taken_at}
            for snapshot in asset.snapshots.all()
        ]
    )


@api_view(["GET"])
def asset_changes(request, pk):
    asset = get_own_asset(request, pk)
    try:
        days = int(request.query_params.get("days", 7))
    except ValueError:
        days = 0
    if not 1 <= days <= MAX_DAYS:
        return Response(
            {"error": f"days must be a number from 1 to {MAX_DAYS}."}, status=400
        )

    changes = changes_since(asset, timezone.now() - timedelta(days=days))
    if changes is None:
        return Response({"compared": False, "new": [], "gone": []})
    return Response(
        {
            "compared": True,
            "older": changes["older"].taken_at,
            "newer": changes["newer"].taken_at,
            "new": [finding_data(finding) for finding in changes["new"]],
            "gone": [finding_data(finding) for finding in changes["gone"]],
        }
    )


@api_view(["POST"])
def asset_check(request, pk):
    asset = get_own_asset(request, pk)
    try:
        snapshot, created = check_asset(asset)
    except CheckError as error:
        return Response({"error": str(error)}, status=400)
    rating, reason = rate(snapshot)
    return Response(
        {
            "created": created,
            "taken_at": snapshot.taken_at,
            "rating": rating,
            "reason": reason,
            "findings": snapshot_findings(snapshot),
        }
    )


@api_view(["GET"])
def finding_list(request):
    """Findings from the latest check of each of the user's assets."""
    kev_only = request.query_params.get("kev") == "true"
    results = []
    for asset in Asset.objects.filter(owner=request.user):
        latest = asset.snapshots.first()
        if latest is None:
            continue
        exploited = {cve.cve_id: cve for cve in exploited_cves(latest)}
        for finding in sorted(finding_set(latest), key=sort_key):
            data = finding_data(finding)
            cve = exploited.get(data["value"]) if data["kind"] == "cve" else None
            if kev_only and cve is None:
                continue
            data["asset_id"] = asset.pk
            data["asset"] = asset.value
            data["exploited"] = cve is not None
            data["kev_name"] = cve.name if cve else ""
            data["kev_due_date"] = cve.due_date if cve else None
            results.append(data)
    return Response(results)
