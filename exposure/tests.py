# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.test import TestCase
from django.urls import reverse

from .forms import AssetForm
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


class AssetFormTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")

    def make_form(self, value):
        return AssetForm({"value": value}, owner=self.user)

    def test_bad_addresses_are_refused(self):
        bad_values = [
            "192.168.1.5",  # private
            "127.0.0.1",  # loopback
            "169.254.1.1",  # link-local
            "100.64.0.1",  # carrier-grade NAT
            "203.0.113.5",  # reserved for documentation
            "224.0.0.1",  # multicast
            "0.0.0.0",
            "2001:4860:4860::8888",  # IPv6
            "999.1.1.1",
            "localhost",
            "127.0.0.0x1",  # another way to write 127.0.0.1
            "192.168.0.0x5",  # another way to write 192.168.0.5
            "example.com...",
            "http://example.com",
            "not a domain",
            "",
        ]
        for value in bad_values:
            with self.subTest(value=value):
                self.assertIn("value", self.make_form(value).errors)

    def test_ip_kind_is_detected(self):
        form = self.make_form("8.8.8.8")
        self.assertTrue(form.is_valid())
        self.assertEqual(form.instance.kind, Asset.Kind.IP)

    def test_domain_kind_is_detected(self):
        form = self.make_form("example.com")
        self.assertTrue(form.is_valid())
        self.assertEqual(form.instance.kind, Asset.Kind.DOMAIN)

    def test_domain_is_cleaned(self):
        form = self.make_form(" Example.COM. ")
        self.assertTrue(form.is_valid())
        self.assertEqual(form.cleaned_data["value"], "example.com")

    def test_duplicate_shows_an_error(self):
        Asset.objects.create(
            owner=self.user, kind=Asset.Kind.DOMAIN, value="example.com"
        )
        self.assertIn("value", self.make_form("EXAMPLE.com.").errors)


class AssetPageTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")
        self.other = User.objects.create_user("other")
        self.asset = Asset.objects.create(
            owner=self.user, kind=Asset.Kind.IP, value="8.8.8.8"
        )
        self.other_asset = Asset.objects.create(
            owner=self.other, kind=Asset.Kind.IP, value="9.9.9.9"
        )
        self.client.force_login(self.user)

    def test_pages_require_login(self):
        self.client.logout()
        urls = [
            reverse("asset_list"),
            reverse("asset_create"),
            reverse("asset_detail", args=[self.asset.pk]),
            reverse("asset_edit", args=[self.asset.pk]),
            reverse("asset_delete", args=[self.asset.pk]),
        ]
        for url in urls:
            with self.subTest(url=url):
                response = self.client.post(url)
                self.assertRedirects(response, f"{reverse('login')}?next={url}")
        self.assertEqual(Asset.objects.count(), 2)

    def test_list_shows_only_own_assets(self):
        response = self.client.get(reverse("asset_list"))
        self.assertContains(response, "8.8.8.8")
        self.assertNotContains(response, "9.9.9.9")

    def test_add_sets_the_owner(self):
        self.client.post(
            reverse("asset_create"), {"value": "example.com", "owner": self.other.pk}
        )
        self.assertEqual(Asset.objects.get(value="example.com").owner, self.user)

    def test_edit_changes_the_label_but_not_the_address(self):
        self.client.post(
            reverse("asset_edit", args=[self.asset.pk]),
            {"label": "DNS", "value": "1.1.1.1", "owner": self.other.pk},
        )
        self.asset.refresh_from_db()
        self.assertEqual(self.asset.label, "DNS")
        self.assertEqual(self.asset.value, "8.8.8.8")
        self.assertEqual(self.asset.owner, self.user)

    def test_detail_page_loads(self):
        response = self.client.get(reverse("asset_detail", args=[self.asset.pk]))
        self.assertContains(response, "8.8.8.8")

    def test_delete_by_post(self):
        self.client.post(reverse("asset_delete", args=[self.asset.pk]))
        self.assertFalse(Asset.objects.filter(pk=self.asset.pk).exists())

    def test_delete_by_get_is_refused(self):
        response = self.client.get(reverse("asset_delete", args=[self.asset.pk]))
        self.assertEqual(response.status_code, 405)
        self.assertTrue(Asset.objects.filter(pk=self.asset.pk).exists())

    def test_another_users_asset_is_404(self):
        pk = self.other_asset.pk
        self.assertEqual(self.client.get(reverse("asset_detail", args=[pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse("asset_edit", args=[pk])).status_code, 404)
        self.assertEqual(
            self.client.post(reverse("asset_edit", args=[pk]), {"label": "x"}).status_code, 404
        )
        self.assertEqual(self.client.post(reverse("asset_delete", args=[pk])).status_code, 404)
        self.other_asset.refresh_from_db()
        self.assertEqual(self.other_asset.label, "")
