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

# Every sample's label ends with this. Sample data has this label AND a sample address
LABEL = "SAMPLE DATA (made up)"
NOTES = "Made-up findings for a demo. This is not a real server."
ADDRESS = "203.0.113.10"  # the Critical sample; the demo counts as loaded while it exists
EXPLOITED_CVE = "CVE-2021-41773"

PORT, SOFTWARE, CVE_ = Finding.Kind.PORT, Finding.Kind.SOFTWARE, Finding.Kind.CVE

# Addresses are reserved for documentation, and .example domains never resolve,
# so none of this belongs to anybody. Each check: how many days ago, and what it
# found as (address, kind, value). One sample for each rating.
SAMPLES = [
    {
        "kind": Asset.Kind.IP, "value": ADDRESS, "name": "Web server", "verified": False,
        "checks": [
            (8, [(ADDRESS, PORT, "22"), (ADDRESS, PORT, "80")]),
            (1, [
                (ADDRESS, PORT, "80"),
                (ADDRESS, PORT, "443"),
                (ADDRESS, PORT, "3389"),
                (ADDRESS, SOFTWARE, "cpe:/a:apache:http_server:2.4.49"),
                (ADDRESS, CVE_, "CVE-2021-44790"),
                (ADDRESS, CVE_, EXPLOITED_CVE),
            ]),
        ],
    },
    {
        # Two addresses, to show findings grouped by address
        "kind": Asset.Kind.DOMAIN, "value": "shop.example", "name": "Online store", "verified": True,
        "checks": [
            (9, [("203.0.113.30", PORT, "80"), ("203.0.113.30", PORT, "443")]),
            (2, [
                ("203.0.113.30", PORT, "80"),
                ("203.0.113.30", PORT, "443"),
                ("203.0.113.30", SOFTWARE, "cpe:/a:f5:nginx:1.20.0"),
                ("203.0.113.30", CVE_, "CVE-2021-23017"),
                ("203.0.113.31", PORT, "443"),
            ]),
        ],
    },
    {
        "kind": Asset.Kind.IP, "value": "198.51.100.7", "name": "Office VPN", "verified": True,
        "checks": [
            (6, [("198.51.100.7", PORT, "443"), ("198.51.100.7", PORT, "3389")]),
        ],
    },
    {
        "kind": Asset.Kind.IP, "value": "198.51.100.20", "name": "Old router", "verified": True,
        "checks": [
            (10, [("198.51.100.20", PORT, "80")]),
            (3, [("198.51.100.20", PORT, "80"), ("198.51.100.20", PORT, "23")]),
        ],
    },
    {
        "kind": Asset.Kind.DOMAIN, "value": "mail.example", "name": "Mail server", "verified": True,
        "checks": [
            (5, [
                ("198.51.100.25", PORT, "25"),
                ("198.51.100.25", PORT, "587"),
                ("198.51.100.25", PORT, "993"),
            ]),
        ],
    },
    {
        "kind": Asset.Kind.IP, "value": "192.0.2.99", "name": "Home lab", "verified": True,
        "checks": [(4, [])],
    },
    {
        "kind": Asset.Kind.DOMAIN, "value": "staging.example", "name": "Staging site", "verified": False,
        "checks": [],
    },
]


SAMPLE_VALUES = [sample["value"] for sample in SAMPLES]


def is_sample_address(value):
    """Return True if an address is one of the samples'. They are all reserved."""
    return value.lower() in SAMPLE_VALUES


def is_sample(asset):
    """Return True if an asset is made-up sample data.

    Both must match: a sample's address, and the label the sample was given.
    Labels can be edited, so a label alone is never enough.
    """
    return asset.value in SAMPLE_VALUES and asset.label.endswith(LABEL)


def only_samples(assets):
    """Narrow a queryset to sample assets.

    The label is compared in Python: SQLite's endswith ignores capitals.
    """
    pks = [asset.pk for asset in assets.filter(value__in=SAMPLE_VALUES) if is_sample(asset)]
    return assets.filter(pk__in=pks)


def samples_of(user):
    """Return a user's sample assets."""
    return only_samples(Asset.objects.filter(owner=user))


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


def demo_assets():
    """Return the demo's sample assets."""
    return only_samples(Asset.objects.filter(owner__username=DEMO_USERNAME))


def demo_asset():
    """Return the demo's Critical sample, or None if the demo isn't loaded."""
    return demo_assets().filter(value=ADDRESS).first()


def load_sample(user):
    """Add every sample asset for a user, replacing older samples."""
    now = timezone.now()
    with transaction.atomic():  # replace the old samples, or change nothing
        samples_of(user).delete()
        for sample in SAMPLES:
            asset = Asset.objects.create(
                owner=user,
                kind=sample["kind"],
                value=sample["value"],
                label=f"{sample['name']} - {LABEL}",
                notes=NOTES,
                verified_at=now - timedelta(days=1) if sample["verified"] else None,
            )
            for days_ago, findings in sample["checks"]:
                snapshot = Snapshot.objects.create(asset=asset)
                # taken_at is filled in automatically, so change it afterwards
                Snapshot.objects.filter(pk=snapshot.pk).update(
                    taken_at=now - timedelta(days=days_ago)
                )
                for ip, kind, value in findings:
                    Finding.objects.create(snapshot=snapshot, ip=ip, kind=kind, value=value)
