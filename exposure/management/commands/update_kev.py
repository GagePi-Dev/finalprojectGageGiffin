# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from exposure.clients import ClientError, fetch_kev
from exposure.models import CVE


class Command(BaseCommand):
    help = "Load CISA's known exploited vulnerabilities into the CVE table."

    def handle(self, *args, **options):
        try:
            entries = fetch_kev()
        except ClientError as error:
            raise CommandError(f"KEV was not updated. {error}") from error

        # All or nothing: an error part way through leaves the old data in place
        with transaction.atomic():
            CVE.objects.update(in_kev=False)  # for CVEs no longer on the list
            for entry in entries:
                CVE.objects.update_or_create(
                    cve_id=entry["cve_id"],
                    defaults={
                        "in_kev": True,
                        "name": entry["name"],
                        "date_added": entry["date_added"],
                        "due_date": entry["due_date"],
                    },
                )

        self.stdout.write(f"Saved {len(entries)} known exploited vulnerabilities.")
