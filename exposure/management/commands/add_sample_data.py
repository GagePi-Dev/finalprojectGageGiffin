# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from exposure.sample import (
    LABEL,
    SAMPLES,
    is_sample,
    is_sample_address,
    kev_is_loaded,
    load_sample,
    samples_of,
)


class Command(BaseCommand):
    help = "Add (or replace) made-up sample assets for a demo."

    def add_arguments(self, parser):
        parser.add_argument("username")
        parser.add_argument(
            "--remove", action="store_true", help="Delete the sample assets instead."
        )

    def handle(self, *args, **options):
        username = options["username"]
        user = get_user_model().objects.filter(username=username).first()
        if user is None:
            raise CommandError(f"There is no user named {username}.")

        # Never replace a real asset that happens to use a sample's address
        # Compared ignoring capitals, like the database's one-address-per-user rule
        for asset in user.assets.all():
            if is_sample_address(asset.value) and not is_sample(asset):
                raise CommandError(f"{asset.value} exists but isn't a sample. Nothing was changed.")

        if options["remove"]:
            removed, details = samples_of(user).delete()
            if not removed:
                raise CommandError(f"{username} has no sample assets.")
            self.stdout.write("Removed the sample assets.")
            return

        if not kev_is_loaded():
            raise CommandError("The KEV list isn't loaded. Run update_kev first.")
        load_sample(user)
        self.stdout.write(f"Added {len(SAMPLES)} sample assets for {username}, labelled \"{LABEL}\".")
