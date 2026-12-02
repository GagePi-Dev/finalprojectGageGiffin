# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from exposure.models import CVE, Asset, Finding, Snapshot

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


class Command(BaseCommand):
    help = "Add (or replace) a made-up sample asset for a demo."

    def add_arguments(self, parser):
        parser.add_argument("username")
        parser.add_argument(
            "--remove", action="store_true", help="Delete the sample asset instead."
        )

    def handle(self, *args, **options):
        username = options["username"]
        user = get_user_model().objects.filter(username=username).first()
        if user is None:
            raise CommandError(f"There is no user named {username}.")

        old = Asset.objects.filter(owner=user, value=ADDRESS).first()
        if old and old.label != LABEL:
            raise CommandError(f"{ADDRESS} exists but isn't the sample. Nothing was changed.")

        if options["remove"]:
            if old is None:
                raise CommandError(f"{username} has no sample asset.")
            old.delete()
            self.stdout.write("Removed the sample asset.")
            return

        if not CVE.objects.filter(cve_id=EXPLOITED_CVE, in_kev=True).exists():
            raise CommandError("The KEV list isn't loaded. Run update_kev first.")

        with transaction.atomic():  # replace the old sample, or change nothing
            if old:
                old.delete()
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
        self.stdout.write(f"Added the sample asset {ADDRESS} for {username}.")
