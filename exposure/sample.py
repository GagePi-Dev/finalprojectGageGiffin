# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

"""Made-up data for the public demo and the add_sample_data command."""

from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.db import transaction
from django.utils import timezone

from .models import CVE, Asset, Finding, Snapshot

# The space matters: the register form refuses it, so nobody can take this name
DEMO_USERNAME = "Demo account"

ADDRESS = "203.0.113.10"  # reserved for documentation, so it belongs to nobody
LABEL = "SAMPLE DATA (made up)"
NOTES = "Made-up findings for a demo. This is not a real server."
EXPLOITED_CVE = "CVE-2021-41773"

# Each check: how many days ago, and what it found
CHECKS = [
    (
        8,
        [
            (Finding.Kind.PORT, "22"),
            (Finding.Kind.PORT, "80"),
        ],
    ),
    (
        1,
        [
            (Finding.Kind.PORT, "80"),
            (Finding.Kind.PORT, "443"),
            (Finding.Kind.PORT, "3389"),
            (Finding.Kind.SOFTWARE, "cpe:/a:apache:http_server:2.4.49"),
            (Finding.Kind.CVE, "CVE-2021-44790"),
            (Finding.Kind.CVE, EXPLOITED_CVE),
        ],
    ),
]


def kev_is_loaded():
    """Return True if the sample's exploited CVE is in the KEV data."""
    return CVE.objects.filter(cve_id=EXPLOITED_CVE, in_kev=True).exists()


def demo_user():
    """Return the demo's owner, made with no usable password."""
    user, created = get_user_model().objects.get_or_create(
        username=DEMO_USERNAME,
        defaults={"password": make_password(None)},  # no usable password
    )
    return user


def demo_asset():
    """Return the demo's sample asset, or None if it isn't loaded."""
    return Asset.objects.filter(
        owner__username=DEMO_USERNAME, value=ADDRESS, label=LABEL
    ).first()


def load_sample(user):
    """Add the sample asset for a user, replacing an older sample."""
    with transaction.atomic():  # replace the old sample, or change nothing
        Asset.objects.filter(owner=user, value=ADDRESS, label=LABEL).delete()
        # Never verified, so Check now always refuses it
        asset = Asset.objects.create(
            owner=user, kind=Asset.Kind.IP, value=ADDRESS, label=LABEL, notes=NOTES
        )
        for days_ago, findings in CHECKS:
            snapshot = Snapshot.objects.create(asset=asset)
            # taken_at is filled in automatically, so change it afterwards
            Snapshot.objects.filter(pk=snapshot.pk).update(
                taken_at=timezone.now() - timedelta(days=days_ago)
            )
            for kind, value in findings:
                Finding.objects.create(
                    snapshot=snapshot, ip=ADDRESS, kind=kind, value=value
                )
    return asset
