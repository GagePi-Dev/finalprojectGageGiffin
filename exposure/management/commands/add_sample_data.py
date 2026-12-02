# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from exposure.models import Asset
from exposure.sample import ADDRESS, LABEL, kev_is_loaded, load_sample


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

        if not kev_is_loaded():
            raise CommandError("The KEV list isn't loaded. Run update_kev first.")
        load_sample(user)
        self.stdout.write(f"Added the sample asset {ADDRESS} for {username}.")
