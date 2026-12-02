# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.test import TestCase
from django.urls import reverse

from .models import Asset, Finding, Snapshot

User = get_user_model()


class HomePageTests(TestCase):
    def test_home_page_loads(self):
        response = self.client.get(reverse("home"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "exposure/home.html")
        self.assertContains(response, "Attack Surface Monitor")


class ModelTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")
        self.asset = Asset.objects.create(
            owner=self.user, kind=Asset.Kind.IP, value="203.0.113.5"
        )

    def test_same_asset_twice_is_refused(self):
        # atomic() lets the test keep using the database after the error
        with self.assertRaises(IntegrityError), transaction.atomic():
            Asset.objects.create(
                owner=self.user, kind=Asset.Kind.IP, value="203.0.113.5"
            )
        self.assertEqual(Asset.objects.count(), 1)

    def test_same_domain_in_different_case_is_refused(self):
        Asset.objects.create(
            owner=self.user, kind=Asset.Kind.DOMAIN, value="Example.com"
        )
        with self.assertRaises(IntegrityError), transaction.atomic():
            Asset.objects.create(
                owner=self.user, kind=Asset.Kind.DOMAIN, value="example.com"
            )

    def test_two_users_can_add_the_same_address(self):
        other = User.objects.create_user("other")
        Asset.objects.create(owner=other, kind=Asset.Kind.IP, value="203.0.113.5")
        self.assertEqual(Asset.objects.count(), 2)

    def test_deleting_an_asset_deletes_its_snapshots_and_findings(self):
        snapshot = Snapshot.objects.create(asset=self.asset)
        Finding.objects.create(
            snapshot=snapshot, ip="203.0.113.5", kind=Finding.Kind.PORT, value="443"
        )
        self.asset.delete()
        self.assertEqual(Snapshot.objects.count(), 0)
        self.assertEqual(Finding.objects.count(), 0)
